# env-sentinel

> 零依赖的 `.env` 配置 Schema 校验器、源码环境变量引用扫描器、密钥泄露检测器与跨环境漂移审计工具。
>
> **Zero-dependency `.env` schema validator, codebase reference scanner, secret-leak detector, and cross-environment drift auditor.**

---

## 项目动机 / Motivation

在现代后端与全栈工程中，环境变量（`.env`、`.env.example`、`docker-compose.yml` 与源码中的 `os.getenv` / `process.env`）经常出现以下隐蔽问题：
1. **文档与代码脱节**：代码里新加了 `os.environ["NEW_KEY"]`，但忘了更新 `.env.example`，导致新成员或 CI 部署时启动失败。
2. **类型与约束失控**：端口填错范围、布尔值拼写不合法、URL 缺少协议头，直到运行时才崩溃。
3. **密钥误提交**：把真实 API Key、JWT 或含密码的数据库连接串误写入 `.env.example` 或源码常量中。
4. **多环境配置漂移**：`.env.dev`、`.env.staging`、`.env.prod` 之间缺失字段或值不一致，人工比对容易遗漏且可能暴露敏感信息。

`env-sentinel` 完全基于 Python 标准库构建（**零第三方运行时依赖**），通过一条命令即可完成全链路静态审计，并原生支持 JSON、Markdown 与 GitHub SARIF 2.1.0 报告输出。

---

## 核心特性 / Key Features

- **稳健的 `.env` 解析器 (`parser.py`)**：支持 `export` 前缀、单引号字面量、双引号转义与多行值、`${VAR:-default}` 变量插值、行内注释剥离，以及重复键与语法异常告警。
- **内联注解 & 独立 Schema 双模式**：既可直接在 `.env.example` 注释中编写 `@required @type port @min 1024 @max 65535 @secret`，也可使用 `env-sentinel.toml` 或 `.env.schema.json`。
- **多语言源码引用扫描 (`scanner.py`)**：
  - **Python AST 深度分析**：精确识别 `os.getenv`、`os.environ.get`、`os.environ[...]`，区分代码内是否提供默认值，并检测源码中的硬编码密钥赋值。
  - **JS/TS / Docker / YAML / Shell 扫描**：识别 `process.env.*`、`import.meta.env.*`、`Dockerfile` 的 `ENV`/`ARG`、`docker-compose.yml` 的 `environment` 与 `${VAR}` 插值，以及 GitHub Actions 的 `${{ secrets.* }}`。
  - 自动遵循 `.gitignore` 与常见构建目录忽略规则。
- **密钥签名与香农熵检测 (`secrets.py`)**：识别 AWS Access Key、GitHub Token、OpenAI/Anthropic Key、Stripe Live Key、Slack Token、Google API Key、PEM 私钥、JWT 与含密码的 URL，并结合占位符过滤减少误报。
- **强类型与约束校验 (`validators.py`)**：内置 `str`、`int`、`float`、`bool`、`port`、`url`、`email`、`ip`、`json`、`path`、`enum(...)`、`regex(...)` 及 `min` / `max` / `min-length` / `max-length` / `deprecated` 校验。
- **跨环境漂移比对 (`diff`) 与安全模板同步 (`sync`)**：对比多个 `.env` 文件时默认对敏感字段脱敏；`sync` 可根据 `.env` 与源码引用自动生成/更新 `.env.example` 并自动脱敏秘密值。
- **CI/CD 友好报告 (`reporters.py`)**：支持彩色终端文本、JSON、Markdown PR 摘要与 **SARIF 2.1.0**（可直接接入 GitHub Code Scanning）。

---

## 目录结构 / Directory Structure

```text
env-sentinel/
├── .gitignore
├── LICENSE
├── README.md
├── environment.yml          # Conda 开发与测试环境定义
├── pyproject.toml           # PEP 621 项目元数据与 CLI 入口
├── env_sentinel/
│   ├── __init__.py          # 公共导出与版本信息
│   ├── __main__.py          # `python -m env_sentinel` 入口
│   ├── models.py            # 核心数据结构 (EnvFile, SchemaRule, Finding, AuditReport...)
│   ├── parser.py            # .env 解析器、@注解提取与 TOML/JSON Schema 加载
│   ├── scanner.py           # Python AST 与 JS/TS/Docker/YAML/Shell 扫描器
│   ├── secrets.py           # 密钥特征匹配、香农熵评分与安全脱敏
│   ├── validators.py        # 类型与范围/正则约束校验器
│   ├── auditor.py           # 审计引擎、跨环境 diff 与模板 sync 生成器
│   ├── reporters.py         # Text / JSON / Markdown / SARIF 格式化输出
│   └── cli.py               # CLI 子命令调度 (audit, diff, scan, sync, init)
├── examples/                # 可直接运行的示例项目夹具
│   ├── .env
│   ├── .env.example
│   ├── docker-compose.yml
│   └── sample_app.py
└── tests/                   # pytest 单元测试与端到端 CLI 测试
    ├── test_auditor.py
    ├── test_cli.py
    ├── test_parser.py
    ├── test_scanner.py
    ├── test_secrets.py
    └── test_validators.py
```

---

## 安装与快速开始 / Installation & Quick Start

### 1. 使用 Conda（推荐）

```bash
git clone https://github.com/Andyt2666/env-sentinel.git
cd env-sentinel
conda env create -f environment.yml
conda activate env-sentinel
```

若已有 Python 3.11+（如 Anaconda Base 环境），也可直接免安装运行或以可编辑模式安装：

```bash
pip install -e ".[dev]"
```

### 2. 对示例目录一键试运行

```bash
python -m env_sentinel audit examples
```

---

## 使用示例 / Usage Examples

### 1. 全链路审计 (`audit`)

自动发现项目中的 `.env`、`.env.example`、`env-sentinel.toml` 与源码文件：

```bash
# 终端可读输出
env-sentinel audit .

# 严格模式（存在 Warning 时返回非零退出码 1，适合 CI）
env-sentinel audit . --strict

# 输出 SARIF 报告用于 GitHub Code Scanning
env-sentinel audit . --format sarif -o env-sentinel.sarif

# 输出 Markdown 报告
env-sentinel audit . --format markdown
```

### 2. `.env.example` 内联 Schema 注解语法

无需维护额外配置文件，直接在 `.env.example` 注释中声明校验规则：

```dotenv
# 运行环境
# @required @type enum(development,staging,production)
APP_ENV=development

# 服务端口
# @required @type port @min 1024 @max 65535
PORT=8000

# JWT 密钥
# @required @secret @min-length 32
JWT_SECRET=your_jwt_secret_here

# 已废弃变量迁移提示
# @deprecated NEW_WEBHOOK_URL
OLD_WEBHOOK_URL=
```

也可通过 `env-sentinel init` 生成 `env-sentinel.toml` 进行集中管理。

### 3. 跨环境配置漂移比对 (`diff`)

```bash
# 自动对含 SECRET/TOKEN/PASSWORD 的字段脱敏
env-sentinel diff .env.example .env .env.prod

# 仅显示存在差异的键
env-sentinel diff .env .env.prod --only-drift
```

### 4. 源码环境变量扫描 (`scan`)

```bash
env-sentinel scan .
env-sentinel scan . --format json
```

### 5. 自动同步 `.env.example` (`sync`)

合并现有 `.env.example` 注解、`.env` 变量与源码新发现的环境变量，同时自动将敏感值替换为安全占位符：

```bash
# 预览生成结果
env-sentinel sync .

# 直接写回 .env.example
env-sentinel sync . --write
```

---

## 审计规则一览 / Audit Rules

| Rule ID | Severity | Description |
| --- | --- | --- |
| `ENV000` | `ERROR` | 指定的 `.env` 文件不存在 |
| `ENV001` | `ERROR` | `.env` 缺少 Schema 声明的必填变量 (`@required`) |
| `ENV002` | `ERROR` | 变量值类型或约束校验失败（如非法端口、URL、枚举、长度等） |
| `ENV003` | `WARNING` | `.env` 或模板中存在重复定义的键 |
| `ENV004` | `WARNING` | `.env` 语法解析警告（如未闭合引号或异常行） |
| `ENV005` | `WARNING` | 仍在使用已标记 `@deprecated` 的变量 |
| `ENV006` | `WARNING` / `INFO` | 源码引用了环境变量，但模板/Schema 中未记录 |
| `ENV007` | `INFO` | `.env` 中存在未在模板/Schema 中记录的额外变量 |
| `ENV008` | `INFO` | 模板/Schema 中声明的变量在源码中未检测到引用 |
| `ENV009` | `WARNING` | `.env` 中的必填敏感变量仍使用模板占位符 |
| `SEC001` | `ERROR` | `.env.example` 模板中疑似提交了真实密钥或高熵凭证 |
| `SEC002` | `ERROR` | 源码中存在疑似硬编码密钥或凭证 |

---

## 运行测试 / Running Tests

```bash
python -m pytest
```

在 Windows Anaconda 环境下可直接指定解释器运行：

```powershell
I:\Anaconda\python.exe -m pytest I:\project\PlayTest\env-sentinel
```

---

## 开源协议 / License

本项目基于 [MIT License](LICENSE) 开源，版权所有 (c) 2026 [Andyt2666](https://github.com/Andyt2666)。
