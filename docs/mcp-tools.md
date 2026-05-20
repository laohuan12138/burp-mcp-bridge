# Burp MCP Tools

当前版本共 `26` 个工具，定义来源见 [McpHttpServer.java](/D:/Gq/code/web/bp/src/main/java/com/gq/burp/mcp/bridge/McpHttpServer.java:707)。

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
| `request.*` | 3 |
| `repeater.*` | 2 |
| `scan.*` | 5 |
| `export.*` | 2 |
| `report.summary` | 1 |
| `workflow.*` | 2 |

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

- 作用：发送原始请求，可附带 mutations
- 权限：`OPERATOR`
- 必填参数：
  - `rawRequest`
- 可选参数：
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

如果是排查连接问题，优先：

1. `GET /health`
2. `bridge.status`
3. `history.search`
