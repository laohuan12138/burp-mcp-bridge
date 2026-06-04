# Burp MCP Bridge

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Java 21](https://img.shields.io/badge/Java-21-blue)](#环境要求)
[![Gradle](https://img.shields.io/badge/Build-Gradle-02303A)](#构建)

Burp Suite 内嵌扩展型 MCP bridge，用来把 Burp 里的 `HTTP history`、`Repeater`、`Scanner`、接口聚合索引等能力暴露给支持 MCP 的 AI 客户端。

工具清单见 [docs/mcp-tools.md](docs/mcp-tools.md)。

## 概览

- Burp 内嵌式 MCP bridge
- 本地 HTTP MCP 服务，默认监听 `127.0.0.1:31337`
- Bridge 页面可切换监听 `127.0.0.1` 或 `0.0.0.0`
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
- [接口聚合与实体关联](#接口聚合与实体关联)
- [被动 AI 扫描](#被动-ai-扫描)
- [Token 持久化](#token-持久化)
- [调试与日志](#调试与日志)
- [当前已知限制](#当前已知限制)

## 特性

- Burp Montoya 扩展，加载后在 Burp 内启动本地 MCP 服务
- 默认监听 `127.0.0.1:31337`
- 可在 Bridge 页把监听地址切到 `0.0.0.0`，供受信任网段内的远端 MCP 客户端连接
- Burp 可视化工作台：`Burp MCP`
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
  - endpoint 到原始 history 的显式关联
  - 语义化路径参数示例与实体值观测
  - 跨 endpoint 的实体值索引
  - 轻量请求链 / 会话流分析
- scope 内 endpoint 去重后的被动 AI 自主扫描
- OpenAI-compatible / Anthropic-compatible 模型接入
- 低风险自动执行与高风险审批挂起
- Web 定向提示词路由与验证优先报告
- 高价值发现同步为 Burp issues
  - Burp Collaborator OOB payload 与 interaction 轮询
  - 基于历史请求参数的自动 OOB 注入与回连轮询
  - 每次 OOB dispatch 独立 payload / session 的精确归因
  - 分级权限与确认门禁
  - 请求/响应脱敏
  - MCP 调用日志与错误日志
  - SQLite 持久化接口索引
  - 更宽松的 MCP session / initialize 兼容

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

- `build/libs/burp-mcp-bridge-1.3.0.jar`
- `build/libs/burp-mcp-bridge-1.3.0-all.jar`

推荐加载 fat jar：

- `build/libs/burp-mcp-bridge-1.3.0-all.jar`

## 安装到 Burp

1. 构建 fat jar
2. 打开 Burp `Extensions`
3. 添加 `Java` 扩展
4. 选择 `build/libs/burp-mcp-bridge-1.3.0-all.jar`
5. 加载成功后，在 Burp 中打开：
   - `Burp MCP`
6. 在 `Burp MCP` 顶层标签内切换：
   - `Bridge`
   - `AI Scan`

## MCP 服务

- 传输：HTTP
- 默认地址：`http://127.0.0.1:31337/mcp`
- 健康检查：`http://127.0.0.1:31337/health`
- 鉴权：
  - `X-Burp-MCP-Token`
  - 或 `Authorization: Bearer <token>`

远端监听说明：

- 当 `Bind host = 127.0.0.1` 时，只接受本机客户端
- 当 `Bind host = 0.0.0.0` 时，仍然默认只接受本机客户端
- 只有在 Bridge 页填写了 `Remote client allowlist` 后，远端 IP 或 CIDR 才会被放行
- 支持示例：
  - `192.168.1.50`
  - `192.168.1.0/24`
  - `10.0.0.0/8`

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

如果你把 Bridge 的监听地址改成 `0.0.0.0`，插件会立即热切换监听地址。面板里生成的 Claude Code 配置仍默认使用 `127.0.0.1`，这是为了本机客户端直接可用；远端客户端请把 URL 主机名替换成 Burp 所在机器的可达 IP，并在 `Remote client allowlist` 中显式放行对应 IP 或 CIDR。

工具清单和字段说明见：

- [docs/mcp-tools.md](docs/mcp-tools.md)

## Claude Code 配置示例

项目级 `.mcp.json`：

```json
{
  "mcpServers": {
    "burp-mcp": {
      "type": "http",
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
- 远端 MCP 客户端白名单
- 写操作与扫描目标白名单
- 生产环境扫描拦截
- HTTP timeout
- history cache TTL
- history max entries
- replay retry count
- token 查看、复制、旋转
- MCP 监听地址切换：`127.0.0.1` / `0.0.0.0`
- MCP 调用日志
- endpoint 索引状态
- SQLite 搜索 / 清空 / 重建

`Burp MCP` 顶层工作台下的 `AI Scan` 页面支持：

- 总开关：
  - `Enable passive AI scanning`
- 模型接入：
  - `Saved models`
  - `Profile name`
  - `Provider type`
  - `Base URL`
  - `API Key`
  - `Model`
  - `Temperature`
  - `Max tokens`
  - `Connect timeout / Read timeout`
  - `Test Model`
  - `Save / Update Profile`
  - `Delete Profile`
- 自动化策略：
  - `READ_ONLY_ANALYSIS`
  - `LOW_RISK_AUTO_WITH_APPROVAL`
  - `FULL_AUTO`
- 严谨模式：
  - `Rigorous mode (verify with Burp requests before reporting findings)`
- 调度与成本控制：
  - `Max concurrency`
  - `Per-host concurrency`
  - `Dedupe window`
  - `Rescan interval`
  - `Max analyses per endpoint`
- 结果与审批：
  - `Sync high-value findings to Burp issues`
  - `Require approval for high-risk actions`
  - `Keep AI raw reasoning`
- 运行状态：
  - 自动模型可用性检测
  - 实时状态摘要
  - 会话 token 摘要卡片
  - 按天 token 统计
  - 按 profile token 统计
  - 最近任务
  - 待审批任务
  - `Risk filter` / `Verification filter`
  - 手动 `Run Sweep Now`
  - `Approve Task` / `Reject Task`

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

## 接口聚合与实体关联

当前的 endpoint 聚合不是简单按完整 URL 去重，而是按“接口形态”归并，核心维度包括：

- HTTP method
- 归一化路径
- 参数结构
- content type
- auth context

例如：

- `/api/user/123/profile`
- `/api/user/456/profile`

会更接近聚合成：

- `/api/user/{int}/profile`

为了避免归一化后 AI 完全失去真实实例值，`endpoints.get` / `endpoints.list` 现在额外返回：

- `relatedHistoryIds`
- `relatedHistoryRefs`
- `concreteUrlExamples`
- `pathParameterExamples`
- `entitySightings`

另外还新增了两个更高层的分析入口：

- `entity.map`
- `workflow.request_chain`

其中：

- `relatedHistoryIds`：可以直接继续调 `history.get`
- `pathParameterExamples`：尽量把机械占位符推断成语义化名字，例如 `userId`、`orderId`
- `entitySightings`：把真实值按实体视角整理出来，告诉 AI：
  - 这个值是什么
  - 出现在哪些位置（path/query/body）
  - 对应哪些 `historyId`
  - 出现过哪些真实 URL

推荐 AI 使用方式：

1. 先 `endpoints.get`
2. 看 `pathParameterExamples` / `entitySightings` 确认真实 ID、UUID 或 query 值
3. 从 `relatedHistoryIds` 里挑一个真实请求
4. 再调用 `history.get`
5. 最后决定是否 `request.replay` / `request.send` / `repeater.from_history`

如果需要跨接口追踪某个值或理解一条请求链，可以进一步使用：

1. `entity.map`
2. `workflow.request_chain`
3. `history.get`

如果需要做 OOB 验证，现在推荐直接走：

1. `scan.oob_start`
2. 读取返回里的 `oobScanId`、`dispatches[*].session.sessionId`、`dispatches[*].payload`
3. 使用 `scan.oob_status` 按 `oobScanId` 聚合查看回连结果

这样 AI 可以直接把回连结果归因到具体参数和具体 dispatch，而不是只知道“这一轮某处触发了回连”。

## 被动 AI 扫描

被动 AI 扫描不是把每一条 history 都直接扔给模型，而是一个本地调度引擎：

1. 监听 Burp history
2. 只处理 scope 内目标
3. 按 endpoint 聚合结果去重调度
4. 自动补充 related history、entity sightings、轻量 request chain 上下文
5. 根据接口形态挑选策略模板
6. 调模型生成结构化分析结果
7. 自动执行低风险动作
8. 把高风险动作挂起等待人工审批
9. 把高价值发现同步到 Burp issues

当前提示词与测试路由已经升级成 Web 定向模式，不再只靠少量通用模板，而是按风险域组合提示词、验证计划和动作白名单。首版重点覆盖：

- `authorization-idor`
- `sqli-input-validation`
- `download-path-traversal`
- `ssrf-oob`
- `upload-content-validation`
- `auth-session-role-tenant`
- `cloud-storage-metadata`
- `container-internal-admin`

设计原则：

- 分层渐进
- 验证优先
- 云 / 容器相关提示词仅在明显命中特征时启用
- 不把外部 skill 原文塞进 prompt，而是只吸收 Web 方法论

模型看到的提示词现在分三层：

1. `Base System Prompt`
2. `Domain Prompt`
3. `Method Prompt`

固定输出字段也升级为：

- `summary`
- `endpointRisk`
- `riskLabels`
- `confidence`
- `interestingParameters`
- `attackSurfaceHints`
- `proposedChecks`
- `proposedActions`
- `autoExecutableActions`
- `approvalRequiredActions`
- `verificationPlan`
- `evidenceHints`
- `reportableOnlyIf`

任务结果里现在也会额外保留：

- `relatedHistoryRefs`
- `concreteUrlExamples`
- `entitySightings`
- `seedEntities`
- `requestChain`
- `replayOrder`

也就是说，被动 AI 扫描现在看到的不是单个聚合接口的“静态截面”，而是会自动带上一小段真实对象和值的链路上下文。

当前支持两类模型协议：

- `OPENAI_COMPATIBLE`
- `ANTHROPIC_COMPATIBLE`

模型配置行为：

- 当前表单配置会持久化保存，重启 Burp 后不会丢失
- 可以保存多个具名模型配置并通过下拉框切换
- 配置完整后，页面会自动检测当前模型是否可用
- `Test Model` 也可以手动触发一次连通性测试，验证：
  - 地址可达
  - API Key 可用
  - 模型能返回符合约定的 JSON

严谨模式行为：

- 开启后，被动 AI 扫描不会仅凭模型判断直接同步漏洞
- 插件会先执行一轮 Burp 内的验证动作
- 只有命中风险域要求的验证信号时，才会把发现同步成 Burp issue
- 没有验证信号时，任务仍会保留在结果列表里，但不自动出漏洞报告
- 如果任务发出了低风险 OOB 探针，插件会在后台继续轮询 Burp Collaborator；一旦看到 interaction，会自动回写到任务验证结果并重新评估是否可报告

当前验证门槛示例：

- `authorization-idor` / `auth-session-role-tenant`
  - 需要看到访问边界差异，而不是仅仅存在 `id` 参数
- `sqli-input-validation`
  - 需要明显数据库错误或行为差异
- `download-path-traversal`
  - 需要文件内容或明确敏感对象内容
- `ssrf-oob`
  - 需要 Collaborator 回连或直接内部内容证据
- `cloud-storage-metadata`
  - 需要对象内容、元数据内容或明确授权缺失信号
- `container-internal-admin`
  - 需要内部管理面或敏感配置内容暴露

调度约束：

- 只分析具备价值的 endpoint：
  - 有参数
  - 或状态码异常
  - 或路径带 `download/file/path/object/admin/export`
- 同一 `fingerprintId` 在冷却窗口内不会重复大量分析
- 只允许模型从插件定义的动作白名单中提议动作

当前低风险自动动作白名单：

- `replay_without_optional_header`
- `swap_id_with_known_example`
- `toggle_http_method`
- `replace_download_like_param_with_safe_probe`
- `replace_path_like_param_with_traversal_probe`
- `start_single_oob_probe`
- `send_single_low_impact_injection_probe`

当前高风险动作会进入审批：

- 批量 OOB
- 激进 SQLi / RCE payload
- 大范围对象枚举
- 可能改变状态的写请求变异

目前这套 Web 定向提示词和验证规则的方法论主要参考：

- OWASP API Security
- SQL injection verification practices
- SSRF / OOB verification practices
- Vulnerability verification / PoC validation workflow
- 本地 `CyberSecuritySkills` / `CyberSecurity-Skills` 中与 Web 相关的路由和验证思路

它们只作为方法论来源，不是插件运行时依赖。

任务状态：

- `QUEUED`
- `RUNNING`
- `COMPLETED`
- `NEEDS_APPROVAL`
- `ERROR`
- `SUPPRESSED`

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
- 完整 Java 异常堆栈到本地日志文件

最近的稳定性增强包括：

- 更宽松的 `initialize` / session 兼容处理
- 对异常 URL 的索引解析兼容增强
- `request.send` / `repeater.*` 的 target 解析与回显
- `history.search` / `endpoints.list` / `params.list` 等列表工具的分页返回
- 被动 AI 扫描的任务调度、审批和 issue 同步状态面板

## 当前已知限制

- `request.send` 和 `repeater.create_tab` 对原始 HTTP/2 请求的兼容性仍在持续优化
- 部分 Burp Scanner API 能力在某些 Burp 版本上可能受限
- SQLite 当前按“当前 history 聚合结果”刷新，不是归档式长期资产库
- 语义化路径参数命名目前基于启发式推断，不保证永远等于真实业务字段名
- 被动 AI 扫描首版仍以 endpoint 去重后的代表请求为主，不做全量逐条 history 深度回放
- 高风险动作审批页当前以任务级审批为主，不是完整的多步骤人工编排台
