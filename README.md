# Funboost Log Viewer

从 [funboost](https://github.com/bfzshen/funboost) 分布式任务调度框架抽离的独立日志查看 Web 服务，提供实时日志查看、搜索和文件浏览功能。

## 功能特性

- **多目录管理**：添加和管理多个日志目录
- **文件浏览**：支持分页、排序（名称、大小、修改时间、创建时间）的文件列表
- **日志搜索**：多行日志条目感知的关键词搜索
- **时间过滤**：基于二分查找的时间范围过滤
- **实时流**：SSE 实时日志推送（最长 5 分钟）
- **ANSI 颜色去除**：清晰显示彩色终端输出
- **安全防护**：路径遍历保护、敏感目录限制
- **零外部依赖**：使用本地 JSON 文件存储配置

## 快速开始

```bash
# 安装依赖
pip install -r requirements.txt

# 启动服务
python run.py
```

访问 `http://localhost:5999/logview`

## 配置说明

编辑 `config.json` 自定义配置：

```json
{
    "authorized_folders": [],
    "stream_max_seconds": 300,
    "max_scan_bytes": 52428800,
    "host": "0.0.0.0",
    "port": 5999,
    "secret_key": "change-me-in-production"
}
```

| 配置项 | 说明 | 默认值 |
|--------|------|--------|
| `authorized_folders` | 允许访问的日志目录列表 | `[]` |
| `stream_max_seconds` | SSE 实时流最大持续时间 | `300` |
| `max_scan_bytes` | 搜索时最大扫描字节数 | `50MB` |
| `host` | 服务绑定地址 | `0.0.0.0` |
| `port` | 服务端口 | `5999` |

## API 接口

| 接口 | 方法 | 说明 |
|------|------|------|
| `/logview` | GET | Web 界面 |
| `/logview/folders` | GET | 获取已授权目录列表 |
| `/logview/folders/add` | POST | 添加日志目录 |
| `/logview/folders/remove` | POST | 移除目录 |
| `/logview/files` | GET | 浏览目录下的文件 |
| `/logview/content` | GET | 读取日志内容 |
| `/logview/stream` | GET | SSE 实时日志流 |
| `/logview/file_info` | GET | 获取文件元信息 |

### 使用示例

```bash
# 添加日志目录
curl -X POST http://localhost:5999/logview/folders/add \
  -H "Content-Type: application/json" \
  -d '{"path": "/var/log"}'

# 浏览文件
curl "http://localhost:5999/logview/files?folder=/var/log"

# 搜索日志
curl "http://localhost:5999/logview/content?file=/var/log/syslog&keyword=error&lines=100"
```

## 项目结构

```
funboost_log_viewer/
├── run.py                      # 应用入口
├── config.json                 # 配置文件
├── requirements.txt            # 依赖
└── funboost_log_viewer/
    ├── __init__.py             # Flask 应用工厂
    ├── config.py               # 配置管理器（JSON 存储）
    ├── routes.py               # API 路由
    ├── service.py              # 核心业务逻辑
    ├── web_helper.py           # 常量定义
    ├── templates/
    │   └── log_viewer.html     # Web 前端
    └── static/                  # 静态资源（软链接）
```

## 日志格式要求

日志解析依赖时间戳识别，支持以下格式：

| 格式 | 示例 |
|------|------|
| `YYYY-MM-DD HH:mm:ss` | 2026-04-27 17:30:00 |
| `YYYY-MM-DD HH:mm` | 2026-04-27 17:30 |
| `YYYY-MM-DD HH` | 2026-04-27 17 |
| `YYYY-MM-DD` | 2026-04-27 |
| ISO 格式 (`T` 分隔) | 2026-04-27T17:30:00 |
| 斜杠分隔 | 2026/04/27 17:30:00 |

**注意**：多行日志条目需以时间戳开头才能被正确识别。

### 功能与时间戳要求

| 功能 | 时间戳要求 |
|------|-----------|
| 文件浏览 | 无 |
| 尾部读取 | 无 |
| 关键词搜索 | 无 |
| 时间范围过滤 | 必须 |
| 二分查找优化 | 必须 |

如日志无标准时间戳，时间过滤会失效，改为扫描整个文件。

## 环境要求

- Python 3.8+
- Flask >= 2.0

## 开源协议

与 [funboost](https://github.com/bfzshen/funboost) 相同。
