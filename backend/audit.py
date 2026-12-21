import io
import logging
import stat
import zipfile
import zlib
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import PurePosixPath
from threading import BoundedSemaphore

from fastapi import HTTPException
from sqlalchemy import Engine, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.database import AuditTask, Finding
from backend.scanner import SourceFile

MAX_UPLOAD_BYTES = 5 * 1024 * 1024
MAX_SOURCE_BYTES = 256 * 1024
MAX_TOTAL_SOURCE_BYTES = 2 * 1024 * 1024
MAX_FILES = 50
LANGUAGES = {".php": "php", ".py": "python"}


@dataclass
class UploadBundle:
    files: list[SourceFile]
    warnings: list[str]


def validate_path(name: str) -> PurePosixPath:
    normalized = name.replace("\\", "/")
    path = PurePosixPath(normalized)
    if (
        not normalized or len(normalized) > 512 or path.is_absolute()
        or ".." in path.parts or ":" in normalized
        or any(ord(char) < 32 for char in normalized)
    ):
        raise HTTPException(status_code=400, detail="文件名或 ZIP 内路径不安全。")
    return path


def decode_source(path: PurePosixPath, data: bytes) -> SourceFile:
    if len(data) > MAX_SOURCE_BYTES:
        raise HTTPException(status_code=413, detail=f"源码文件 {path} 超过 256 KiB。")
    if not data or b"\x00" in data:
        raise HTTPException(status_code=400, detail=f"源码文件 {path} 为空或包含二进制内容。")
    try:
        source = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail=f"源码文件 {path} 不是 UTF-8 编码。") from None
    if not source.strip():
        raise HTTPException(status_code=400, detail=f"源码文件 {path} 为空。")
    return SourceFile(str(path), LANGUAGES[path.suffix.lower()], source)


def read_upload(filename: str, data: bytes) -> UploadBundle:
    path = validate_path(filename)
    if len(filename) > 255:
        raise HTTPException(status_code=400, detail="上传文件名不能超过 255 个字符。")
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="上传文件不能超过 5 MiB。")
    if path.suffix.lower() in LANGUAGES:
        return UploadBundle([decode_source(PurePosixPath(path.name), data)], [])
    if path.suffix.lower() != ".zip":
        raise HTTPException(status_code=415, detail="仅支持 .php、.py 或 .zip 文件。")
    files = []
    ignored = 0
    total = 0
    seen = set()
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            if len(entries) > 200 or sum(item.file_size for item in entries) > 8 * 1024 * 1024:
                raise HTTPException(status_code=413, detail="ZIP 超过 200 个条目或解压总量超过 8 MiB。")
            for entry in entries:
                entry_path = validate_path(entry.orig_filename)
                kind = stat.S_IFMT(entry.external_attr >> 16)
                if kind not in {0, stat.S_IFREG, stat.S_IFDIR} or entry.flag_bits & 1:
                    raise HTTPException(status_code=400, detail="不支持链接、特殊文件或加密 ZIP。")
                if entry.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
                    raise HTTPException(status_code=400, detail="ZIP 仅支持存储或 Deflate 压缩方式。")
                if entry.is_dir():
                    continue
                name = str(entry_path).casefold()
                if name in seen:
                    raise HTTPException(status_code=400, detail="ZIP 包含重复文件路径。")
                seen.add(name)
                if entry_path.suffix.lower() not in LANGUAGES or set(entry_path.parts) & {"vendor", "node_modules", ".git", "__MACOSX"}:
                    ignored += 1
                    continue
                if entry.file_size > MAX_SOURCE_BYTES or entry.file_size > 200 * max(entry.compress_size, 1):
                    raise HTTPException(status_code=413, detail="ZIP 中源码过大或压缩比异常。")
                with archive.open(entry) as stream:
                    raw = stream.read(MAX_SOURCE_BYTES + 1)
                total += len(raw)
                if total > MAX_TOTAL_SOURCE_BYTES or len(files) >= MAX_FILES:
                    raise HTTPException(status_code=413, detail="每次最多 50 个源码文件，源码总量最多 2 MiB。")
                files.append(decode_source(entry_path, raw))
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, EOFError, ValueError, zlib.error):
        raise HTTPException(status_code=400, detail="ZIP 已损坏或使用了不支持的压缩格式。") from None
    if not files:
        raise HTTPException(status_code=400, detail="ZIP 中没有可审计的 PHP 或 Python 源码。")
    warnings = [f"已忽略 {ignored} 个非源码或第三方依赖文件。"] if ignored else []
    return UploadBundle(files, warnings)


logger = logging.getLogger(__name__)
job_slots = BoundedSemaphore(2)


def recover_interrupted_tasks(engine: Engine) -> None:
    with Session(engine) as session:
        session.execute(
            update(AuditTask).where(AuditTask.status.in_(["pending", "running"])).values(
                status="failed", error_message="服务重启导致审计中断，请重新上传。",
                completed_at=datetime.now(UTC),
            )
        )
        session.commit()


def run_audit(task_id: int, bundle: UploadBundle, engine: Engine) -> None:
    try:
        from backend.reviewer import ReviewError, fuse_candidate, review_candidate
        from backend.scanner import scan_sources

        settings = get_settings()
        with Session(engine) as session:
            task = session.get(AuditTask, task_id)
            if task is None:
                return
            task.status = "running"
            task.progress = 10
            session.commit()
            result = scan_sources(bundle.files)
            warnings = bundle.warnings + result.warnings
            task.warning_message = "\n".join(warnings) or None
            task.progress = 40
            session.commit()
            reviewed = 0
            review_failed = False
            for index, candidate in enumerate(result.candidates):
                review = None
                error = False
                if task.mode == "hybrid" and reviewed < settings.llm_max_candidates and not review_failed:
                    try:
                        review = review_candidate(candidate, settings)
                    except ReviewError:
                        review_failed = True
                        error = True
                        warnings.append("大模型复核失败，本条及剩余未复核候选保留为待复核；可检查模型配置后重新审计。")
                    reviewed += 1
                elif task.mode == "hybrid" and review_failed:
                    error = True
                values = asdict(candidate)
                values.update(fuse_candidate(candidate, review, review_error=error))
                session.add(Finding(task_id=task_id, **values))
                task.progress = 40 + int(55 * (index + 1) / max(len(result.candidates), 1))
                task.warning_message = "\n".join(warnings) or None
                session.commit()
            if task.mode == "hybrid" and len(result.candidates) > settings.llm_max_candidates:
                warnings.append(f"模型每次最多复核 {settings.llm_max_candidates} 条候选，其余保留规则结果。")
            if task.mode == "rule":
                warnings.append("本次仅规则检测，所有发现为候选，未经大模型或人工确认。")
            task.warning_message = "\n".join(warnings) or None
            task.status = "completed"
            task.progress = 100
            task.completed_at = datetime.now(UTC)
            session.commit()
    except Exception as exc:
        logger.error("Audit task %s failed (%s)", task_id, type(exc).__name__)
        try:
            with Session(engine) as session:
                task = session.get(AuditTask, task_id)
                if task is not None:
                    task.status = "failed"
                    task.error_message = "审计未能完成，请检查数据库和服务终端后重试；已产生的部分结果不代表完整报告。"
                    task.completed_at = datetime.now(UTC)
                    session.commit()
        except SQLAlchemyError:
            logger.error("Unable to save failed state for task %s", task_id)
    finally:
        job_slots.release()
