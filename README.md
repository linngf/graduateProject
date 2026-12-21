# 代码安全审计辅助工具

本地单用户 Web 应用：上传 PHP / Python 源码（或 ZIP 压缩包），通过 AST 规则粗筛与可选的大模型复核，给出漏洞候选、评分与修复建议，并支持人工复核标注和历史报告查看。（毕业设计项目）

## 功能

- **源码上传与审计**：支持单个 `.php` / `.py` 文件或 `.zip` 压缩包，后台异步执行审计任务并显示进度
- **规则粗筛**：基于 tree-sitter 的 PHP / Python AST 分析，规则定义在 `rules.yaml`
  - 检测类型：命令注入、硬编码密钥、不安全反序列化、SQL 注入、XSS
- **大模型复核（可选）**：`hybrid` 模式下调用 OpenAI 兼容接口（如 DeepSeek）对规则候选做二次研判，综合得分
- **审计报告**：按严重程度 / 漏洞类型 / 结论汇总候选发现，给出代码片段、原因与修复建议
- **人工复核**：可标记「确认漏洞 / 误报」并填写备注
- **安全防护**：仅允许本机访问、上传大小与文件数限制、ZIP 路径校验、CSP 与安全响应头

## 技术栈

- 后端：FastAPI、SQLAlchemy + MySQL（PyMySQL）、pydantic-settings、openai SDK
- 分析：tree-sitter、tree-sitter-php、tree-sitter-python、PyYAML
- 前端：原生 HTML / CSS / JavaScript + Bootstrap

## 目录结构

```
backend/
  main.py        # FastAPI 入口与 API 路由
  audit.py       # 上传解析与审计流程
  scanner.py     # AST 规则扫描器
  reviewer.py    # 大模型复核
  database.py    # ORM 模型与数据库连接
  config.py      # 配置读取（config.env）
frontend/        # 工作台 / 历史记录 / 审计报告页面
rules.yaml       # 审计规则定义
run.py           # 启动脚本
```

## 快速开始

环境要求：Python 3.10+、MySQL 8

```bash
# 1. 安装依赖
pip install -r requirements.txt

# 2. 初始化数据库（MySQL 中先创建库和用户）
#    CREATE DATABASE code_audit DEFAULT CHARSET utf8mb4;
#    CREATE USER 'audit'@'127.0.0.1' IDENTIFIED BY '你的密码';
#    GRANT ALL PRIVILEGES ON code_audit.* TO 'audit'@'127.0.0.1';
#    FLUSH PRIVILEGES;
#    然后创建数据表：
python -c "from backend.database import Base, get_engine; Base.metadata.create_all(get_engine())"

# 3. 复制并填写配置
cp config.env.example config.env

# 4. 启动
python run.py
```

启动后在浏览器打开 http://127.0.0.1:8001

## 配置说明（config.env）

| 变量 | 说明 |
| --- | --- |
| `DB_HOST` / `DB_PORT` / `DB_NAME` / `DB_USER` / `DB_PASSWORD` | MySQL 连接信息（必填，否则只能查看页面无法执行审计） |
| `LLM_BASE_URL` / `LLM_API_KEY` / `LLM_MODEL` | OpenAI 兼容的大模型接口配置（可选，用于 `hybrid` 复核模式） |

> `config.env` 含本地密钥，已被 `.gitignore` 忽略，不会提交到仓库；请从 `config.env.example` 复制后自行填写。

## 使用说明

1. 在工作台选择 `.php` / `.py` 文件或 `.zip`，选择检测模式（仅规则 / 规则 + 大模型复核）后提交
2. 在历史记录中查看任务进度与状态
3. 完成后进入报告页查看候选发现，并做人工复核标注
