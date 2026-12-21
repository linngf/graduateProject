import logging
from collections import Counter
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import PurePosixPath
from typing import Annotated, Literal
from urllib.parse import urlsplit

from fastapi import BackgroundTasks, Depends, FastAPI, File, Form, HTTPException, Path, Query, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, field_serializer
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import Headers
from starlette.middleware.trustedhost import TrustedHostMiddleware

from backend.audit import MAX_UPLOAD_BYTES, job_slots, read_upload, recover_interrupted_tasks, run_audit
from backend.config import FRONTEND_DIR, get_settings
from backend.database import AuditTask, Finding, get_db, get_engine


class HealthResponse(BaseModel):
    status: Literal["ok"] = "ok"
    phase: Literal["ready"] = "ready"
    database_configured: bool
    llm_configured: bool
    audit_available: bool = True


class TaskResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    filename: str
    status: str
    created_at: datetime
    completed_at: datetime | None
    error_message: str | None
    warning_message: str | None
    mode: str
    file_count: int
    progress: int

    @field_serializer("created_at", "completed_at")
    def serialize_time(self, value: datetime | None) -> str | None:
        if value is None:
            return None
        return value.replace(tzinfo=UTC).isoformat() if value.tzinfo is None else value.isoformat()


class TaskListResponse(BaseModel):
    items: list[TaskResponse]
    total: int
    limit: int
    offset: int


class FindingResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    task_id: int
    file_path: str
    line_number: int
    vulnerability_type: str
    severity: str
    code_snippet: str
    snippet_start_line: int
    rule_id: str
    rule_score: float | None
    llm_verdict: str | None
    llm_confidence: float | None
    final_score: float | None
    decision: str
    manual_status: str
    manual_note: str | None
    reviewed_at: datetime | None
    reason: str | None
    suggestion: str | None

    @field_serializer("reviewed_at")
    def serialize_reviewed_at(self, value: datetime | None) -> str | None:
        if value is None:
            return None
        return value.replace(tzinfo=UTC).isoformat() if value.tzinfo is None else value.isoformat()


class ManualReviewUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    status: Literal["unreviewed", "confirmed", "false_positive"]
    note: str = Field(default="", max_length=1000)


class ReportSummary(BaseModel):
    total: int
    by_severity: dict[str, int]
    by_type: dict[str, int]
    by_decision: dict[str, int]


class ReportResponse(BaseModel):
    task: TaskResponse
    findings: list[FindingResponse]
    summary: ReportSummary


class UploadGuard:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        method = scope.get("method", "")
        path = scope.get("path", "")
        guarded_upload = method == "POST" and path == "/api/tasks"
        guarded_delete = method == "DELETE" and path.startswith("/api/tasks/")
        guarded_review = method == "PATCH" and path.startswith("/api/findings/")
        if scope["type"] != "http" or not (guarded_upload or guarded_delete or guarded_review):
            await self.app(scope, receive, send)
            return
        headers = Headers(scope=scope)
        origin = headers.get("origin")
        try:
            origin_allowed = not origin or (
                urlsplit(origin).netloc == headers.get("host") and urlsplit(origin).scheme in {"http", "https"}
            )
        except ValueError:
            origin_allowed = False
        if headers.get("x-audit-request") != "1" or not origin_allowed:
            await JSONResponse({"detail": "请从本地审计页面发起请求。"}, status_code=403)(scope, receive, send)
            return
        if guarded_delete or guarded_review:
            await self.app(scope, receive, send)
            return
        limit = MAX_UPLOAD_BYTES + 64 * 1024
        chunks = []
        size = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > limit:
                await JSONResponse({"detail": "上传请求过大，文件上限为 5 MiB。"}, status_code=413)(scope, receive, send)
                return
            chunks.append(chunk)
            if not message.get("more_body", False):
                break
        body = b"".join(chunks)
        delivered = False

        async def replay():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        await self.app(scope, replay, send)


@asynccontextmanager
async def lifespan(app: FastAPI):
    if get_settings().database_configured:
        try:
            await run_in_threadpool(recover_interrupted_tasks, get_engine())
        except SQLAlchemyError:
            logging.getLogger(__name__).warning("Database is unavailable or requires initialization.")
    yield


app = FastAPI(
    title="代码安全审计辅助工具",
    description="本地单用户静态审计：AST 规则粗筛、可选大模型复核和历史报告。仅支持单进程运行。",
    version="1.0.0",
    lifespan=lifespan,
)
app.add_middleware(UploadGuard)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost", "testserver"])
app.mount("/assets", StaticFiles(directory=FRONTEND_DIR / "assets"), name="assets")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    if request.url.path in {"/", "/history", "/report"} or request.url.path.startswith("/assets/"):
        response.headers["Cache-Control"] = "no-cache"
    if request.url.path in {"/", "/history", "/report"}:
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'"
        )
    return response


@app.exception_handler(SQLAlchemyError)
async def database_error(request: Request, exc: SQLAlchemyError) -> JSONResponse:
    return JSONResponse(
        status_code=503,
        content={"detail": "数据库暂不可用，请检查 MySQL 服务、连接配置及数据表初始化情况。"},
    )


@app.get("/api/health", response_model=HealthResponse, tags=["服务状态"])
def health() -> HealthResponse:
    settings = get_settings()
    return HealthResponse(
        database_configured=settings.database_configured,
        llm_configured=settings.llm_configured,
    )


@app.get("/api/tasks", response_model=TaskListResponse, tags=["审计任务"])
def list_tasks(
    db: Annotated[Session, Depends(get_db)],
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> TaskListResponse:
    total = db.scalar(select(func.count()).select_from(AuditTask)) or 0
    tasks = db.scalars(
        select(AuditTask).order_by(AuditTask.id.desc()).offset(offset).limit(limit)
    ).all()
    return TaskListResponse(
        items=[TaskResponse.model_validate(task) for task in tasks],
        total=total,
        limit=limit,
        offset=offset,
    )


@app.post("/api/tasks", status_code=202, response_model=TaskResponse, tags=["审计任务"])
def create_task(
    background_tasks: BackgroundTasks,
    db: Annotated[Session, Depends(get_db)],
    file: Annotated[UploadFile, File()],
    name: Annotated[str, Form(max_length=100)] = "",
    mode: Annotated[Literal["rule", "hybrid"], Form()] = "rule",
) -> TaskResponse:
    if mode == "hybrid" and not get_settings().llm_configured:
        raise HTTPException(status_code=503, detail="尚未配置大模型，请先配置后重启服务，或选择仅规则检测。")
    try:
        bundle = read_upload(file.filename or "", file.file.read(MAX_UPLOAD_BYTES + 1))
    finally:
        file.file.close()
    if not job_slots.acquire(blocking=False):
        raise HTTPException(status_code=429, detail="已有两个审计任务运行中，请稍后重试。")
    try:
        filename = PurePosixPath((file.filename or "").replace("\\", "/")).name
        task = AuditTask(
            name=name.strip() or filename[:100], filename=filename, mode=mode,
            file_count=len(bundle.files), status="pending", progress=0,
            warning_message="\n".join(bundle.warnings) or None,
        )
        db.add(task)
        db.flush()
        response = TaskResponse.model_validate(task)
        engine = db.get_bind()
        db.commit()
        background_tasks.add_task(run_audit, response.id, bundle, engine)
        return response
    except Exception:
        job_slots.release()
        raise


@app.get("/api/tasks/{task_id}", response_model=TaskResponse, tags=["审计任务"])
def get_task(
    task_id: Annotated[int, Path(gt=0)], db: Annotated[Session, Depends(get_db)]
) -> AuditTask:
    task = db.get(AuditTask, task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="审计任务不存在。")
    return task


@app.delete("/api/tasks/{task_id}", status_code=204, tags=["审计任务"])
def delete_task(
    task_id: Annotated[int, Path(gt=0)], db: Annotated[Session, Depends(get_db)]
) -> None:
    task = db.get(AuditTask, task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="审计任务不存在。")
    if task.status in {"pending", "running"}:
        raise HTTPException(status_code=409, detail="任务正在处理中，完成或失败后才能删除。")
    db.delete(task)
    db.commit()


@app.get("/api/reports/{task_id}", response_model=ReportResponse, tags=["审计报告"])
def get_report(
    task_id: Annotated[int, Path(gt=0)], db: Annotated[Session, Depends(get_db)]
) -> ReportResponse:
    task = db.get(AuditTask, task_id)
    if task is None:
        raise HTTPException(status_code=404, detail="审计任务不存在。")
    if task.status != "completed":
        raise HTTPException(status_code=409, detail="任务尚未完成，暂无可查看的审计报告。")
    findings = db.scalars(
        select(Finding).where(Finding.task_id == task_id).order_by(Finding.id)
    ).all()
    return ReportResponse(
        task=TaskResponse.model_validate(task),
        findings=[FindingResponse.model_validate(finding) for finding in findings],
        summary=ReportSummary(
            total=len(findings),
            by_severity=dict(Counter(finding.severity for finding in findings)),
            by_type=dict(Counter(finding.vulnerability_type for finding in findings)),
            by_decision=dict(Counter(finding.decision for finding in findings)),
        ),
    )


@app.patch("/api/findings/{finding_id}", response_model=FindingResponse, tags=["人工复核"])
def update_manual_review(
    finding_id: Annotated[int, Path(gt=0)],
    payload: ManualReviewUpdate,
    db: Annotated[Session, Depends(get_db)],
) -> Finding:
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(status_code=404, detail="候选发现不存在。")
    task = db.get(AuditTask, finding.task_id)
    if task is None or task.status != "completed":
        raise HTTPException(status_code=409, detail="任务未完成，暂不能保存人工复核。")
    finding.manual_status = payload.status
    finding.manual_note = payload.note or None
    finding.reviewed_at = None if payload.status == "unreviewed" else datetime.now(UTC)
    db.commit()
    db.refresh(finding)
    return finding


@app.get("/", include_in_schema=False)
def index_page() -> FileResponse:
    return FileResponse(FRONTEND_DIR / "index.html")


@app.get("/history", include_in_schema=False)
def history_page() -> FileResponse:
    return FileResponse(FRONTEND_DIR / "history.html")


@app.get("/report", include_in_schema=False)
def report_page() -> FileResponse:
    return FileResponse(FRONTEND_DIR / "report.html")
