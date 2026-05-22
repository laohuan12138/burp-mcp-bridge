# Burp MCP Tools

当前版本共 `33` 个工具，定义来源见 [McpHttpServer.java](/D:/Gq/code/web/bp/src/main/java/com/gq/burp/mcp/bridge/McpHttpServer.java:707)。

## 通用约定

- MCP endpoint：`http://127.0.0.1:31337/mcp`
- 鉴权：`X-Burp-MCP-Token` 或 `Authorization: Bearer <token>`
- 权限等级：
  - `READ_ONLY`
  - `OPERATOR`
  - `ACTIVE_SECURITY`
- 高权限工具通常还需要 `confirm=true`，除非你在 Burp 面板里关闭确认

典型调用结构：

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "history.search",
    "arguments": {
      "host": "example.com",
      "accessLevel": "READ_ONLY"
    }
  }
}
```

统一返回结构：

```json
{
  "content": [
    {
      "type": "text",
      "text": "{...}"
    }
  ],
  "structuredContent": {
    "metadata": {},
    "data": {},
    "artifacts": {}
  },
  "isError": false
}
```

## 被动 AI 扫描页面

除了 MCP tools，本插件还新增了一个独立的 Burp 页面：

- `Burp MCP AI Scan`

它不是新的 MCP tool，而是插件内部的被动 AI 扫描调度台，用来：

- 监听 scope 内 history
- 按 endpoint 去重调度 AI 分析
- 管理低风险自动动作与高风险审批
- 查看最近任务、错误和待审批项目
- 同步高价值发现到 Burp issues

当前支持的模型协议：

- `OPENAI_COMPATIBLE`
- `ANTHROPIC_COMPATIBLE`

当前 AI Scan 的 Web 定向风险域包括：

- `authorization-idor`
- `sqli-input-validation`
- `download-path-traversal`
- `ssrf-oob`
- `upload-content-validation`
- `auth-session-role-tenant`
- `cloud-storage-metadata`
- `container-internal-admin`

模型返回的关键字段除了原有的 `summary` / `endpointRisk`，还包括：

- `riskLabels`
- `confidence`
- `attackSurfaceHints`
- `proposedChecks`
- `verificationPlan`
- `reportableOnlyIf`

严谨模式下，只有命中这些风险域各自的验证条件，结果才会自动同步为 Burp issue。

如果任务里触发了 `start_single_oob_probe`，插件还会在后台持续轮询对应 Collaborator session；一旦出现 interaction，任务的 `verificationConfirmed` 和 `verificationSummary` 会自动更新，不需要再手动补查一次。

自动化策略：

- `READ_ONLY_ANALYSIS`
- `LOW_RISK_AUTO_WITH_APPROVAL`
- `FULL_AUTO`

## 工具总览

| 分组 | 数量 |
| --- | ---: |
| `history.*` | 3 |
| `scope.list` | 1 |
| `issues.list` | 1 |
| `bridge.status` | 1 |
| `endpoints.*` | 3 |
| `params.list` | 1 |
| `auth.map` | 1 |
| `collaborator.*` | 3 |
| `entity.map` | 1 |
| `request.*` | 3 |
| `repeater.*` | 2 |
| `scan.*` | 7 |
| `export.*` | 2 |
| `report.summary` | 1 |
| `workflow.*` | 3 |

## 1. History

### `history.search`

- 作用：搜索 Burp proxy history
- 权限：`READ_ONLY`
- 常用参数：
  - `host`
  - `method`
  - `pathLike`
  - `status`
  - `accessLevel`

示例：

```json
{
  "name": "history.search",
  "arguments": {
    "host": "api.example.com",
    "method": "POST"
  }
}
```

### `history.get`

- 作用：按 `id` 获取单条历史请求和响应
- 权限：`READ_ONLY`
- 必填参数：
  - `id`

### `history.similar`

- 作用：按归一化路径查相似请求
- 权限：`READ_ONLY`
- 必填参数：
  - `id`

## 2. Scope / Issues / Bridge

### `scope.list`

- 作用：列出 Burp scope 中出现过的 host
- 权限：`READ_ONLY`

### `issues.list`

- 作用：列出 Burp Site map 中已有的 Scanner issues
- 权限：`READ_ONLY`

### `bridge.status`

- 作用：查看 MCP bridge、Burp 缓存和稳定性配置状态
- 权限：`READ_ONLY`
- 适合排查：
  - 连不上
  - 超时
  - history 缓存是否命中
  - 当前超时和重试配置

## 3. Endpoints

### `endpoints.list`

- 作用：列出去重后的接口资产
- 权限：`READ_ONLY`
- 常用参数：
  - `host`
  - `pathLike`
  - `method`
  - `authContext`
  - `page`
  - `includeSamples`

### `endpoints.get`

- 作用：查看某个聚合接口的参数、样本请求和响应摘要
- 权限：`READ_ONLY`
- 必填参数：
  - `fingerprintId`
- 关键返回字段：
  - `relatedHistoryIds`
  - `relatedHistoryRefs`
  - `concreteUrlExamples`
  - `pathParameterExamples`
  - `entitySightings`

说明：

- `relatedHistoryIds`：这个聚合接口当前绑定的代表性原始 history id，可直接继续调 `history.get`
- `relatedHistoryRefs`：这些 id 对应的轻量引用，包含 `url`、`method`、`statusCode`
- `concreteUrlExamples`：这个归一化接口最近见过的真实 URL 示例
- `pathParameterExamples`：归一化路径里的占位符实际出现过的值，优先用语义化名字，例如 `userId -> ["123","456"]`
- `entitySightings`：把 sample requests 里真实出现过的值按实体视角整理出来，展示：
  - `name`
  - `value`
  - `valueType`
  - `locations`
  - `historyIds`
  - `urls`

推荐用法：

1. 先 `endpoints.get`
2. 看 `pathParameterExamples` 和 `entitySightings`，先确认真实 ID / UUID / query 参数值
3. 从 `relatedHistoryIds` 里挑一个真实请求
4. 再用 `history.get` 看完整请求包和响应包
5. 最后再决定是否 `request.replay` / `request.send`

### `endpoints.diff`

- 作用：对比两个聚合接口
- 权限：`READ_ONLY`
- 必填参数：
  - `left`
  - `right`

## 4. Params / Auth

### `params.list`

- 作用：列出所有观测到的参数
- 权限：`READ_ONLY`

### `auth.map`

- 作用：汇总每个接口的鉴权上下文
- 权限：`READ_ONLY`

### `collaborator.generate_payload`

- 作用：创建 Burp Collaborator 会话并生成 OOB payload
- 权限：`ACTIVE_SECURITY`
- 常用参数：
  - `label`
  - `customData`
  - `withoutServerLocation`
  - `confirm`

### `collaborator.sessions`

- 作用：列出当前 bridge 进程里的 Collaborator 会话
- 权限：`READ_ONLY`

### `collaborator.poll`

- 作用：轮询某个 Collaborator 会话，或整次 OOB 扫描的 interactions
- 权限：`READ_ONLY`
- 可选参数：
  - `sessionId`
  - `oobScanId`
  - `payload`

### `entity.map`

- 作用：构建跨 endpoint 的实体值索引
- 权限：`READ_ONLY`
- 常用参数：
  - `nameLike`
  - `valueLike`
  - `location`
  - `offset`
  - `limit`

返回的每一项会告诉你：

- 这个值的语义名
- 真实值
- 值类型
- 出现位置
- 出现于哪些 endpoint
- 对应哪些 `historyId`
- 出现过哪些 URL

## 5. Request

### `request.replay`

- 作用：重放历史请求
- 权限：`OPERATOR`
- 必填参数：
  - `requestId`
- 常用可选参数：
  - `accessLevel`
  - `confirm`

### `request.send`

- 作用：发送原始请求，或基于某条历史请求直接发送，可附带 mutations
- 权限：`OPERATOR`
- 可选参数：
  - `rawRequest`
  - `requestId`
  - `mutations`
  - `accessLevel`
  - `confirm`

示例：

```json
{
  "name": "request.send",
  "arguments": {
    "rawRequest": "GET /api/user?id=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
    "confirm": true
  }
}
```

### `request.mutate`

- 作用：基于历史请求做修改但不发送
- 权限：`OPERATOR`
- 必填参数：
  - `requestId`
  - `mutations`

## 6. Repeater

### `repeater.create_tab`

- 作用：把原始请求直接送进 Burp Repeater
- 权限：`OPERATOR`
- 必填参数：
  - `rawRequest`
- 可选参数：
  - `tabName`

### `repeater.from_history`

- 作用：把历史请求送进 Repeater
- 权限：`OPERATOR`
- 必填参数：
  - `requestId`
- 可选参数：
  - `tabName`

## 7. Scan

### `scan.passive_analyze`

- 作用：对单条历史请求做轻量被动分析
- 权限：`READ_ONLY`
- 必填参数：
  - `requestId`

### `scan.active_start`

- 作用：启动单条请求的 Burp Active Scan
- 权限：`ACTIVE_SECURITY`
- 必填参数：
  - `requestId`
- 可选参数：
  - `scanProfile`
  - `rateLimitPolicy`
  - `confirm`

### `scan.batch_start`

- 作用：按 host 过滤后批量启动 Active Scan
- 权限：`ACTIVE_SECURITY`
- 可选参数：
  - `host`
  - `confirm`

### `scan.status`

- 作用：查看扫描任务状态
- 权限：`READ_ONLY`
- 必填参数：
  - `taskId`

### `scan.oob_start`

- 作用：为每次参数注入生成独立 Collaborator payload / session，自动注入历史请求参数并发起 OOB 探测
- 权限：`ACTIVE_SECURITY`
- 必填参数：
  - `requestId`
- 可选参数：
  - `label`
  - `customData`
  - `withoutServerLocation`
  - `injectionMode`
  - `parameterNames`
  - `parameterTypes`
  - `confirm`

返回重点字段：

- `oobScanId`
- `dispatches[*].dispatchId`
- `dispatches[*].session.sessionId`
- `dispatches[*].payload`
- `dispatches[*].injection`

### `scan.oob_status`

- 作用：轮询某个 OOB 会话，或整次 OOB 扫描的 Collaborator interactions
- 权限：`READ_ONLY`
- 可选参数：
  - `sessionId`
  - `oobScanId`
  - `payload`

### `scan.stop`

- 作用：停止扫描任务
- 权限：`ACTIVE_SECURITY`
- 必填参数：
  - `taskId`
  - `confirm`

## 8. Export / Report

### `export.openapi_candidate`

- 作用：从聚合接口生成 OpenAPI 草稿
- 权限：`READ_ONLY`

### `export.collection`

- 作用：生成类似 Postman 的集合数据
- 权限：`READ_ONLY`

### `report.summary`

- 作用：输出高层流量和接口摘要
- 权限：`READ_ONLY`

## 9. Workflow

### `workflow.capture_login_context`

- 作用：抓取可能包含登录态、cookie、token 的上下文请求
- 权限：`OPERATOR`

### `workflow.request_chain`

- 作用：围绕某条历史请求，按共享实体值推断轻量请求链
- 权限：`READ_ONLY`
- 必填参数：
  - `requestId`
- 可选参数：
  - `maxDepth`
  - `maxNodes`

返回内容包括：

- `seed`
- `seedEntities`
- `chain`
- `replayOrder`

### `workflow.regression_pack`

- 作用：把一组历史请求打包成回归包
- 权限：`OPERATOR`
- 必填参数：
  - `requestIds`

## Mutations 说明

`request.send` 和 `request.mutate` 支持 `mutations` 数组，当前支持：

- `set-header`
- `set-parameter`
- `set-body`
- `set-method`

示例：

```json
[
  {
    "op": "set-header",
    "name": "X-Test",
    "value": "1"
  },
  {
    "op": "set-parameter",
    "name": "id",
    "value": "2",
    "type": "URL"
  }
]
```

`set-parameter` 的 `type` 当前支持：

- `URL`
- `BODY`
- `COOKIE`
- `XML`
- `XML_ATTRIBUTE`
- `MULTIPART_ATTRIBUTE`
- `JSON`

## 推荐调用链

常见工作流可以这样串：

1. `history.search`
2. `endpoints.list`
3. `endpoints.get`
4. `request.replay`
5. `scan.active_start`
6. `scan.status`

更复杂的场景推荐：

1. `entity.map`
2. `workflow.request_chain`
3. `history.get`
4. `repeater.from_history` / `request.send`

OOB / Collaborator 场景推荐：

1. `collaborator.generate_payload`
2. 把 payload 放进 `request.send` / `repeater.create_tab`
3. `collaborator.poll`

如果希望自动做一轮参数注入式 OOB 探测：

1. `scan.oob_start`
2. 读取 `oobScanId` 和 `dispatches[*].session.sessionId`
3. `scan.oob_status`

如果是排查连接问题，优先：

1. `GET /health`
2. `bridge.status`
3. `history.search`
