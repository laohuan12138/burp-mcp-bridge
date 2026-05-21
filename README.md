# Burp MCP Bridge

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Java 21](https://img.shields.io/badge/Java-21-blue)](#环境要求)
[![Gradle](https://img.shields.io/badge/Build-Gradle-02303A)](#构建)

Burp Suite 内嵌扩展型 MCP bridge，用来把 Burp 里的 `HTTP history`、`Repeater`、`Scanner`、接口聚合索引等能力暴露给支持 MCP 的 AI 客户端。

工具清单见 [docs/mcp-tools.md](docs/mcp-tools.md)。

## 概览

- Burp 内嵌式 MCP bridge
- 本地 HTTP MCP 服务，默认监听 `127.0.0.1:31337`
- 面向 Claude Code 等 MCP 客户端
- 支持接口聚合、去重、发包、Repeater、扫描、SQLite 索引

## 快速导航

- [特性](#特性)
- [环境要求](#环境要求)
- [构建](#构建)
- [安装到 Burp](#安装到-burp)
- [MCP 服务](#mcp-服务)
- [Claude Code 配置示例](#claude-code-配置示例)
- [Burp 面板说明](#burp-面板说明)
- [SQLite 接口索引](#sqlite-接口索引)
- [Token 持久化](#token-持久化)
- [调试与日志](#调试与日志)
- [当前已知限制](#当前已知限制)

## 特性

- Burp Montoya 扩展，加载后在 Burp 内启动本地 MCP 服务
- 默认监听 `127.0.0.1:31337`
- Burp 可视化面板：`Burp MCP`
- MCP tools 分组：
  - `history.*`
  - `scope.list`
  - `issues.list`
  - `bridge.status`
  - `endpoints.*`
  - `params.list`
  - `auth.map`
  - `request.*`
  - `repeater.*`
  - `scan.*`
  - `export.*`
  - `report.summary`
  - `workflow.*`
- 核心能力：
  - 接口去重与路径归一化
  - 参数结构提取
  - 响应结构摘要
  - 鉴权上下文识别
  - 分级权限与确认门禁
  - 请求/响应脱敏
  - MCP 调用日志与错误日志
  - SQLite 持久化接口索引

## 环境要求

- Java 21
- Burp Suite（支持 Montoya API）
- Gradle Wrapper（仓库已包含）

默认不依赖任何固定本机路径。只要 `JAVA_HOME` 指向 Java 21，或者 Java 21 已在 `PATH` 中即可。

## 构建

Linux/macOS:

```bash
./gradlew build
./gradlew fatJar
```

Windows:

```bat
gradlew.bat build
gradlew.bat fatJar
```

如果当前机器安装了多个 JDK，建议显式设置 `JAVA_HOME` 到 Java 21 后再构建。

产物默认位于：

- `build/libs/burp-mcp-bridge-0.1.0.jar`
- `build/libs/burp-mcp-bridge-0.1.0-all.jar`

推荐加载 fat jar：

- `build/libs/burp-mcp-bridge-0.1.0-all.jar`

## 安装到 Burp

1. 构建 fat jar
2. 打开 Burp `Extensions`
3. 添加 `Java` 扩展
4. 选择 `build/libs/burp-mcp-bridge-0.1.0-all.jar`
5. 加载成功后，在 Burp 中打开 `Burp MCP` 面板

## MCP 服务

- 传输：HTTP
- 默认地址：`http://127.0.0.1:31337/mcp`
- 健康检查：`http://127.0.0.1:31337/health`
- 鉴权：
  - `X-Burp-MCP-Token`
  - 或 `Authorization: Bearer <token>`

支持的 MCP 方法：

- `initialize`
- `notifications/initialized`
- `ping`
- `tools/list`
- `tools/call`
- `resources/list`
- `resources/templates/list`
- `prompts/list`

当前实现偏向兼容常见 MCP 客户端，允许比严格规范更宽松的初始化流程。

## Claude Code 配置示例

项目级 `.mcp.json`：

```json
{
  "mcpServers": {
    "burp-mcp": {
      "url": "http://127.0.0.1:31337/mcp",
      "headers": {
        "X-Burp-MCP-Token": "YOUR_TOKEN_FROM_BURP_PANEL"
      }
    }
  }
}
```

也可以使用 Bearer token：

```json
{
  "mcpServers": {
    "burp-mcp": {
          "type": "http",
          "url": "http://127.0.0.1:31337/mcp",
          "headers": {
            "X-Burp-MCP-Token": "9515e067fef3085883ff572afc728cab8e00"
          }
        }
  }
}
```

## opencode配置实例

```json
mcp:{
    "burp-mcp": {
      "type": "remote",
      "url": "http://127.0.0.1:31337/mcp",
      "enabled": true,
      "headers": {
        "X-Burp-MCP-Token": "xxxxx"
      }
    }
}
```



## Burp 面板说明

面板支持：

- 默认权限等级：
  - `READ_ONLY`
  - `OPERATOR`
  - `ACTIVE_SECURITY`
- `confirm=true` 门禁开关
- 写操作与扫描目标白名单
- 生产环境扫描拦截
- HTTP timeout
- history cache TTL
- history max entries
- replay retry count
- token 查看、复制、旋转
- MCP 调用日志
- endpoint 索引状态
- SQLite 搜索 / 清空 / 重建

如果希望 AI 直接以高权限工作，可在面板中设置：

- `Default access level = ACTIVE_SECURITY`
- 关闭 `Require confirm=true for operator actions`
- 如确有需要，再关闭 `Require confirm=true for active security actions`

## SQLite 接口索引

插件会把去重后的接口聚合结果持久化到 SQLite，用于：

- 加速 `endpoints.*`、`params.list`、`auth.map`
- 支持面板里的 `Search DB`
- 支持增量索引刷新

默认文件名：

- `burp-mcp-index.sqlite3`

默认位置：

- 扩展 jar 同目录
- 如果面板里设置了数据库目录 override，则优先使用 override 目录

需要注意：

- `Clear DB` 是清空表数据，不是删除 SQLite 文件本身
- SQLite 文件大小不会因为清空数据立即缩小
- 当前索引更接近“当前 Burp history 的聚合快照”，不是长期跨项目资产仓库

## Token 持久化

`X-Burp-MCP-Token` 默认会持久化保存，不会因为 Burp 重启而自动变化。

当前行为：

- 首次启动时生成 token
- 后续优先复用已有 token
- 只有手动点击 `Rotate Token` 或手动修改 token 时才变化

额外会在运行目录写入：

- `burp-mcp-token.txt`

## 调试与日志

面板和本地日志可用于排查问题：

- MCP 调用日志：Burp 面板中查看
- 健康状态：`GET /health`
- bridge 状态：`bridge.status`
- 本地错误堆栈：
  - `burp-mcp-bridge.log`

默认会记录：

- 最近 MCP 调用
- 最近错误分类
- 索引状态
- 数据库状态

## 当前已知限制

- `request.send` 和 `repeater.create_tab` 对原始 HTTP/2 请求的兼容性仍在持续优化
- 部分 Burp Scanner API 能力在某些 Burp 版本上可能受限
- SQLite 当前按“当前 history 聚合结果”刷新，不是归档式长期资产库


## 后续方向

- 更稳的 HTTP/2 -> HTTP/1.1 请求规范化
- 更强的 Repeater/发包兼容处理
- 更完整的 MCP tool schema 和返回结构
- host/project 级索引隔离
- 更长期的资产归档模式
