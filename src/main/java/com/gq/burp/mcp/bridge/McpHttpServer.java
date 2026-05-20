package com.gq.burp.mcp.bridge;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.gq.burp.mcp.burp.BurpFacade;
import com.gq.burp.mcp.config.PluginConfig;
import com.gq.burp.mcp.config.RuntimeSettings;
import com.gq.burp.mcp.core.EndpointIndexCache;
import com.gq.burp.mcp.core.EndpointIndexStore;
import com.gq.burp.mcp.core.RequestMutationEngine;
import com.gq.burp.mcp.core.TrafficIntelligenceService;
import com.gq.burp.mcp.model.EndpointAggregate;
import com.gq.burp.mcp.model.HistoryEntry;
import com.gq.burp.mcp.model.McpCallContext;
import com.gq.burp.mcp.security.AccessLevel;
import com.gq.burp.mcp.security.AuditLogger;
import com.gq.burp.mcp.security.PolicyEngine;
import com.gq.burp.mcp.security.Redactor;
import com.gq.burp.mcp.util.Jsons;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

public class McpHttpServer
{
    private static final int MAX_RECENT_CALLS = 50;
    private final PluginConfig config;
    private final RuntimeSettings runtimeSettings;
    private final PolicyEngine policyEngine;
    private final AuditLogger auditLogger;
    private final BurpFacade burpFacade;
    private final TrafficIntelligenceService trafficIntelligenceService;
    private final EndpointIndexCache endpointIndexCache;
    private final EndpointIndexStore endpointIndexStore;
    private final String extensionFilename;
    private final RequestMutationEngine mutationEngine = new RequestMutationEngine();
    private final Redactor redactor;
    private final Path logFilePath;
    private HttpServer server;
    private ScheduledExecutorService indexExecutor;
    private volatile boolean initialized;
    private volatile String sessionId;
    private volatile String lastMethod = "";
    private volatile long lastRequestEpochMs;
    private volatile String lastError = "";
    private final List<Map<String, Object>> recentErrors = Collections.synchronizedList(new ArrayList<Map<String, Object>>());
    private final List<Map<String, Object>> recentCalls = Collections.synchronizedList(new ArrayList<Map<String, Object>>());
    private final ThreadLocal<Map<String, Object>> requestLogContext = new ThreadLocal<Map<String, Object>>();
    private final ThreadLocal<Object> currentRequestId = new ThreadLocal<Object>();

    public McpHttpServer(
        PluginConfig config,
        RuntimeSettings runtimeSettings,
        PolicyEngine policyEngine,
        AuditLogger auditLogger,
        BurpFacade burpFacade,
        String extensionFilename
    )
    {
        this.config = config;
        this.runtimeSettings = runtimeSettings;
        this.policyEngine = policyEngine;
        this.auditLogger = auditLogger;
        this.burpFacade = burpFacade;
        this.extensionFilename = extensionFilename == null ? "" : extensionFilename;
        this.trafficIntelligenceService = new TrafficIntelligenceService(config, Jsons.MAPPER);
        this.endpointIndexStore = new EndpointIndexStore(McpHttpServer.class, this.extensionFilename, runtimeSettings.getIndexDbDirectory());
        this.endpointIndexCache = new EndpointIndexCache(this.trafficIntelligenceService, this::historyForIndexing, this.endpointIndexStore);
        this.redactor = new Redactor(config);
        this.logFilePath = this.endpointIndexStore.dbPath().getParent().resolve("burp-mcp-bridge.log");
    }

    public void start()
    {
        try
        {
            server = HttpServer.create(new InetSocketAddress(config.getBindHost(), config.getBindPort()), 0);
            server.createContext("/health", new JsonHandler(exchange -> bridgeHealth()));
            server.createContext("/mcp", new JsonHandler(this::handleMcp));
            server.setExecutor(Executors.newCachedThreadPool());
            server.start();
            startIndexRefreshLoop();
        }
        catch (IOException e)
        {
            throw new IllegalStateException("Unable to start MCP bridge", e);
        }
    }

    public void stop()
    {
        if (server != null)
        {
            server.stop(0);
        }
        if (indexExecutor != null)
        {
            indexExecutor.shutdownNow();
        }
    }

    public Map<String, Object> statusSnapshot()
    {
        return bridgeStatus();
    }

    public Map<String, Object> healthSnapshot()
    {
        return bridgeHealth();
    }

    public Map<String, Object> rebuildIndexNow()
    {
        endpointIndexCache.refreshNow();
        return endpointIndexCache.status();
    }

    public Map<String, Object> clearIndexDatabase()
    {
        return endpointIndexCache.clearPersistentIndex();
    }

    public Map<String, Object> searchIndexDatabase(String query, int limit)
    {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("query", query == null ? "" : query);
        payload.put("limit", Math.max(1, Math.min(200, limit)));
        payload.put("database", endpointIndexStore.status());
        payload.put("items", endpointIndexCache.searchPersistentIndex(query, limit));
        return payload;
    }

    public List<Map<String, Object>> recentCallLogs()
    {
        synchronized (recentCalls)
        {
            return new ArrayList<Map<String, Object>>(recentCalls);
        }
    }

    public void clearRecentCallLogs()
    {
        synchronized (recentCalls)
        {
            recentCalls.clear();
        }
    }

    public String logFilePath()
    {
        return logFilePath.toAbsolutePath().toString();
    }

    private void noteRequest(String method)
    {
        lastMethod = method == null ? "" : method;
        lastRequestEpochMs = System.currentTimeMillis();
    }

    private void noteError(String scope, Exception e)
    {
        String message = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
        String category = classifyError(scope, e, message);
        lastError = scope + ": " + message;
        synchronized (recentErrors)
        {
            recentErrors.add(0, Map.of(
                "timestamp", System.currentTimeMillis(),
                "scope", scope,
                "category", category,
                "message", message
            ));
            while (recentErrors.size() > 20)
            {
                recentErrors.remove(recentErrors.size() - 1);
            }
        }
        writeStackTraceLog(scope, category, e);
    }

    private void beginRequestLog(HttpExchange exchange)
    {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("timestamp", System.currentTimeMillis());
        payload.put("httpMethod", exchange.getRequestMethod());
        payload.put("path", exchange.getRequestURI() == null ? "" : exchange.getRequestURI().getPath());
        payload.put("remote", exchange.getRemoteAddress() == null ? "" : String.valueOf(exchange.getRemoteAddress()));
        requestLogContext.set(payload);
        currentRequestId.remove();
    }

    private void appendRequestLog(String key, Object value)
    {
        Map<String, Object> payload = requestLogContext.get();
        if (payload != null && value != null)
        {
            payload.put(key, value);
        }
    }

    private void finalizeRequestLog(int statusCode, boolean ok, long durationMs, int responseBytes, String errorMessage)
    {
        Map<String, Object> payload = requestLogContext.get();
        if (payload == null)
        {
            payload = new LinkedHashMap<>();
            payload.put("timestamp", System.currentTimeMillis());
        }
        payload.put("statusCode", statusCode);
        payload.put("ok", ok);
        payload.put("durationMs", durationMs);
        payload.put("responseBytes", responseBytes);
        if (errorMessage != null && !errorMessage.isBlank())
        {
            payload.put("error", errorMessage);
        }
        synchronized (recentCalls)
        {
            recentCalls.add(0, payload);
            while (recentCalls.size() > MAX_RECENT_CALLS)
            {
                recentCalls.remove(recentCalls.size() - 1);
            }
        }
        requestLogContext.remove();
        currentRequestId.remove();
    }

    private void writeStackTraceLog(String scope, String category, Throwable throwable)
    {
        try
        {
            Files.createDirectories(logFilePath.getParent());
            StringWriter stackWriter = new StringWriter();
            throwable.printStackTrace(new PrintWriter(stackWriter));

            StringBuilder builder = new StringBuilder();
            builder.append("[").append(java.time.ZonedDateTime.now()).append("] ");
            builder.append("scope=").append(scope);
            builder.append(" category=").append(category);
            builder.append(" lastMethod=").append(lastMethod == null ? "" : lastMethod);
            Object requestId = currentRequestId.get();
            if (requestId != null)
            {
                builder.append(" requestId=").append(requestId);
            }
            Map<String, Object> context = requestLogContext.get();
            if (context != null)
            {
                Object toolName = context.get("toolName");
                if (toolName != null)
                {
                    builder.append(" tool=").append(toolName);
                }
                Object rpcMethod = context.get("rpcMethod");
                if (rpcMethod != null)
                {
                    builder.append(" rpc=").append(rpcMethod);
                }
            }
            builder.append(System.lineSeparator());
            builder.append(stackWriter);
            builder.append(System.lineSeparator());

            Files.writeString(
                logFilePath,
                builder.toString(),
                StandardCharsets.UTF_8,
                StandardOpenOption.CREATE,
                StandardOpenOption.WRITE,
                StandardOpenOption.APPEND
            );
        }
        catch (IOException ignored)
        {
        }
    }

    private void startIndexRefreshLoop()
    {
        if (burpFacade == null)
        {
            return;
        }
        indexExecutor = Executors.newSingleThreadScheduledExecutor(runnable ->
        {
            Thread thread = new Thread(runnable, "burp-mcp-endpoint-index");
            thread.setDaemon(true);
            return thread;
        });
        indexExecutor.scheduleWithFixedDelay(() ->
        {
            try
            {
                endpointIndexCache.refreshIfChanged(Math.max(2_000L, runtimeSettings.getHistoryCacheTtlMs() * 2L));
            }
            catch (RuntimeException e)
            {
                noteError("index", e);
            }
        }, 1, 3, TimeUnit.SECONDS);
    }

    private Object handleMcp(HttpExchange exchange) throws IOException
    {
        if ("GET".equalsIgnoreCase(exchange.getRequestMethod()))
        {
            noteRequest("GET /mcp");
            appendRequestLog("rpcMethod", "GET /mcp");
            return jsonResponse(200, protocolInfo(), Collections.emptyMap());
        }
        if ("DELETE".equalsIgnoreCase(exchange.getRequestMethod()))
        {
            noteRequest("DELETE /mcp");
            appendRequestLog("rpcMethod", "DELETE /mcp");
            validateOrigin(exchange);
            if (!exchange.getRemoteAddress().getAddress().isLoopbackAddress())
            {
                throw new IllegalStateException("MCP bridge only accepts loopback clients");
            }
            enforceAuth(exchange);
            String requestSessionId = exchange.getRequestHeaders().getFirst("Mcp-Session-Id");
            if (sessionId != null && sessionId.equals(requestSessionId))
            {
                initialized = false;
                sessionId = null;
                return new ResponsePayload(204, "application/json; charset=utf-8", new byte[0], Map.of("MCP-Protocol-Version", "2025-06-18"));
            }
            return new ResponsePayload(404, "application/json; charset=utf-8", new byte[0], Map.of("MCP-Protocol-Version", "2025-06-18"));
        }
        if (!"POST".equalsIgnoreCase(exchange.getRequestMethod()))
        {
            throw new IllegalArgumentException("MCP bridge only accepts POST");
        }
        validateOrigin(exchange);
        validateProtocolVersion(exchange);
        if (!exchange.getRemoteAddress().getAddress().isLoopbackAddress())
        {
            throw new IllegalStateException("MCP bridge only accepts loopback clients");
        }
        enforceAuth(exchange);

        Map<String, Object> payload = Jsons.readMap(exchange.getRequestBody());
        Object id = payload.get("id");
        currentRequestId.set(id);
        String method = String.valueOf(payload.get("method"));
        noteRequest(method);
        appendRequestLog("rpcMethod", method);
        appendRequestLog("requestId", id == null ? "" : String.valueOf(id));
        Map<String, Object> params = castMap(payload.get("params"));

        if ("initialize".equals(method))
        {
            initialized = true;
            sessionId = UUID.randomUUID().toString();
            return jsonResponse(200, envelope(id, Map.of(
                "protocolVersion", negotiateProtocolVersion(params),
                "capabilities", Map.of(
                    "tools", Map.of("listChanged", false),
                    "resources", Map.of("subscribe", false, "listChanged", false),
                    "prompts", Map.of("listChanged", false)
                ),
                "serverInfo", Map.of("name", "burp-mcp-bridge", "version", "0.1.0"),
                "instructions", "Use tools/list to discover tools, then tools/call to invoke them. This server exposes Burp Suite traffic, repeater, and scan operations over HTTP MCP."
            )), Map.of(
                "Mcp-Session-Id", sessionId,
                "MCP-Protocol-Version", negotiateProtocolVersion(params)
            ));
        }
        if ("notifications/initialized".equals(method) || "initialized".equals(method))
        {
            initialized = true;
            return new ResponsePayload(
                202,
                "application/json; charset=utf-8",
                new byte[0],
                sessionHeaders(protocolVersionFromRequest(exchange))
            );
        }
        if ("ping".equals(method))
        {
            return responseForRequest(exchange, envelope(id, Collections.emptyMap()));
        }
        if ("tools/list".equals(method))
        {
            ensureInitialized(exchange);
            return responseForRequest(exchange, envelope(id, Map.of("tools", toolDefinitions())));
        }
        if ("tools/call".equals(method))
        {
            String toolName = String.valueOf(params.get("name"));
            appendRequestLog("toolName", toolName);
            Map<String, Object> arguments = castMap(params.getOrDefault("arguments", Map.of()));
            ensureInitialized(exchange);
            return responseForRequest(exchange, envelope(id, callTool(toolName, arguments)));
        }
        if ("resources/list".equals(method))
        {
            ensureInitialized(exchange);
            return responseForRequest(exchange, envelope(id, Map.of("resources", Collections.emptyList())));
        }
        if ("resources/templates/list".equals(method))
        {
            ensureInitialized(exchange);
            return responseForRequest(exchange, envelope(id, Map.of("resourceTemplates", Collections.emptyList())));
        }
        if ("prompts/list".equals(method))
        {
            ensureInitialized(exchange);
            return responseForRequest(exchange, envelope(id, Map.of("prompts", Collections.emptyList())));
        }

        throw new JsonRpcException(-32601, "Unsupported MCP method: " + method);
    }

    private Map<String, Object> callTool(String toolName, Map<String, Object> arguments)
    {
        McpCallContext context = new McpCallContext(
            parseAccessLevel(arguments.get("accessLevel")),
            Boolean.parseBoolean(String.valueOf(arguments.getOrDefault("confirm", false)))
        );

        List<HistoryEntry> history = null;
        Map<String, EndpointAggregate> endpointMap = null;

        switch (toolName)
        {
            case "history.search":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.READ_ONLY, false);
                history = history(history);
                return success(toolName, history, paginateList(
                    toolName,
                    arguments,
                    projectHistoryEntries(trafficIntelligenceService.searchHistory(history, arguments), booleanArg(arguments, "includeRaw", false))
                ));
            case "history.get":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.READ_ONLY, false);
                history = history(history);
                return success(toolName, history, history.stream().filter(item -> Objects.equals(item.getId(), arguments.get("id"))).findFirst().orElse(null));
            case "history.similar":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.READ_ONLY, false);
                history = history(history);
                return success(toolName, history, similar(history, String.valueOf(arguments.get("id"))));
            case "scope.list":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.READ_ONLY, false);
                return success(toolName, List.of(), burpFacade == null ? List.of() : burpFacade.inScopeHosts());
            case "issues.list":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.READ_ONLY, false);
                return success(toolName, List.of(), paginateList(
                    toolName,
                    arguments,
                    burpFacade == null ? List.of() : burpFacade.issues()
                ));
            case "bridge.status":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.READ_ONLY, false);
                return success(toolName, List.of(), bridgeStatus());
            case "endpoints.list":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.READ_ONLY, false);
                history = history(history);
                endpointMap = endpointMap(endpointMap, history);
                return success(toolName, history, paginateList(
                    toolName,
                    arguments,
                    projectEndpointAggregates(
                        trafficIntelligenceService.filterAndSortEndpoints(new ArrayList<>(endpointMap.values()), arguments),
                        booleanArg(arguments, "includeSamples", false),
                        booleanArg(arguments, "includeRaw", false)
                    )
                ));
            case "endpoints.get":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.READ_ONLY, false);
                history = history(history);
                endpointMap = endpointMap(endpointMap, history);
                return success(toolName, history, projectEndpointAggregate(
                    endpointMap.get(String.valueOf(arguments.get("fingerprintId"))),
                    true,
                    booleanArg(arguments, "includeRaw", false)
                ));
            case "endpoints.diff":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.READ_ONLY, false);
                history = history(history);
                endpointMap = endpointMap(endpointMap, history);
                return success(toolName, history, endpointDiff(endpointMap, String.valueOf(arguments.get("left")), String.valueOf(arguments.get("right"))));
            case "params.list":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.READ_ONLY, false);
                history = history(history);
                endpointMap = endpointMap(endpointMap, history);
                return success(toolName, history, paginateList(
                    toolName,
                    arguments,
                    flattenParams(endpointMap)
                ));
            case "auth.map":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.READ_ONLY, false);
                history = history(history);
                endpointMap = endpointMap(endpointMap, history);
                return success(toolName, history, paginateList(
                    toolName,
                    arguments,
                    authMap(endpointMap)
                ));
            case "request.replay":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.OPERATOR, true);
                history = history(history);
                return replayFromHistory(history, String.valueOf(arguments.get("requestId")), toolName);
            case "request.send":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.OPERATOR, true);
                return sendRawOrMutated(arguments, toolName);
            case "request.mutate":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.OPERATOR, true);
                history = history(history);
                return mutateOnly(history, arguments, toolName);
            case "repeater.create_tab":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.OPERATOR, true);
                return repeaterCreate(arguments, toolName);
            case "repeater.from_history":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.OPERATOR, true);
                history = history(history);
                return repeaterFromHistory(history, String.valueOf(arguments.get("requestId")), String.valueOf(arguments.getOrDefault("tabName", "")), toolName);
            case "scan.passive_analyze":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.READ_ONLY, false);
                history = history(history);
                return success(toolName, history, trafficIntelligenceService.passiveAnalyze(findHistory(history, String.valueOf(arguments.get("requestId")))));
            case "scan.active_start":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.ACTIVE_SECURITY, true);
                history = history(history);
                return startScan(history, String.valueOf(arguments.get("requestId")), toolName);
            case "scan.batch_start":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.ACTIVE_SECURITY, true);
                history = history(history);
                return startBatchScan(history, arguments, toolName);
            case "scan.status":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.READ_ONLY, false);
                return success(toolName, List.of(), burpFacade == null ? Map.of("message", "Burp unavailable") : burpFacade.taskStatus(String.valueOf(arguments.get("taskId"))));
            case "scan.stop":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.ACTIVE_SECURITY, true);
                if (burpFacade != null)
                {
                    burpFacade.stopTask(String.valueOf(arguments.get("taskId")));
                }
                return success(toolName, List.of(), Map.of("stopped", true));
            case "export.openapi_candidate":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.READ_ONLY, false);
                history = history(history);
                endpointMap = endpointMap(endpointMap, history);
                return success(toolName, history, openApiCandidate(endpointMap));
            case "export.collection":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.READ_ONLY, false);
                history = history(history);
                endpointMap = endpointMap(endpointMap, history);
                return success(toolName, history, postmanCollection(endpointMap));
            case "report.summary":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.READ_ONLY, false);
                history = history(history);
                endpointMap = endpointMap(endpointMap, history);
                return success(toolName, history, reportSummary(history, endpointMap));
            case "workflow.capture_login_context":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.OPERATOR, true);
                history = history(history);
                return success(toolName, history, loginContext(history));
            case "workflow.regression_pack":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.OPERATOR, true);
                history = history(history);
                return success(toolName, history, regressionPack(history, arguments));
            default:
                throw new IllegalArgumentException("Unsupported tool: " + toolName);
        }
    }

    private Map<String, Object> success(String toolName, List<HistoryEntry> history, Object data)
    {
        auditLogger.log(toolName, "call", "", true);
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("metadata", Map.of(
            "source", "burp-mcp-bridge",
            "scopeChecked", true,
            "deduped", toolName.startsWith("endpoints."),
            "truncated", history.size() >= runtimeSettings.getHistoryMaxEntries(),
            "redacted", true
        ));
        payload.put("data", data);
        payload.put("artifacts", Map.of("auditLogSize", auditLogger.recentEvents().size()));

        return Map.of(
            "content", List.of(Map.of("type", "text", "text", safeJson(payload))),
            "structuredContent", payload,
            "isError", false
        );
    }

    private Map<String, Object> replayFromHistory(List<HistoryEntry> history, String requestId, String toolName)
    {
        HistoryEntry entry = findHistory(history, requestId);
        HttpRequest request = requestFromEntry(entry);
        policyEngine.checkTarget(toolName, request.url(), AccessLevel.OPERATOR, false);
        HttpRequestResponse response = burpFacade == null ? null : burpFacade.replay(request);
        auditLogger.log(toolName, "replay", entry.getUrl(), true);
        return success(toolName, history, Map.of(
            "requestId", requestId,
            "request", redactor.redactRequest(request),
            "response", response == null || response.response() == null ? "" : redactor.redactResponse(response.response())
        ));
    }

    private Map<String, Object> sendRawOrMutated(Map<String, Object> arguments, String toolName)
    {
        HttpRequest request;
        HttpService service;
        if (arguments.containsKey("rawRequest"))
        {
            request = rawRequestToHttpRequest(arguments);
            service = request.httpService();
        }
        else
        {
            throw new IllegalArgumentException("request.send currently requires rawRequest");
        }

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> mutations = (List<Map<String, Object>>) arguments.get("mutations");
        request = mutationEngine.mutate(request, mutations);
        request = ensureBoundService(request, service);
        policyEngine.checkTarget(toolName, request.url(), AccessLevel.OPERATOR, false);
        HttpRequestResponse response = burpFacade == null ? null : burpFacade.replay(request);
        auditLogger.log(toolName, "send", request.url(), true);
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("request", redactor.redactRequest(request));
        payload.put("response", response == null || response.response() == null ? "" : redactor.redactResponse(response.response()));
        payload.put("resolvedTarget", describeService(request.httpService()));
        payload.put("responseMeta", describeResponse(response == null ? null : response.response()));
        return success(toolName, List.of(), payload);
    }

    private HttpRequest rawRequestToHttpRequest(Map<String, Object> arguments)
    {
        String rawRequest = String.valueOf(arguments.get("rawRequest"));
        String explicitTargetUrl = stringArg(arguments, "targetUrl");
        Boolean explicitSecure = arguments.containsKey("secure") ? booleanArg(arguments, "secure", false) : null;

        if (explicitTargetUrl != null && !explicitTargetUrl.isBlank())
        {
            java.net.URI uri = java.net.URI.create(explicitTargetUrl);
            boolean secure = explicitSecure != null ? explicitSecure : "https".equalsIgnoreCase(uri.getScheme());
            int port = uri.getPort() == -1 ? (secure ? 443 : 80) : uri.getPort();
            return ensureBoundService(HttpRequest.httpRequest(rawRequest), HttpService.httpService(uri.getHost(), port, secure));
        }

        String[] lines = rawRequest.split("\\r?\\n");
        if (lines.length == 0 || lines[0].isBlank())
        {
            throw new IllegalArgumentException("rawRequest must include a valid request line");
        }

        String[] requestLine = lines[0].split(" ");
        if (requestLine.length < 2)
        {
            throw new IllegalArgumentException("rawRequest request line is invalid");
        }

        String requestTarget = requestLine[1].trim();
        if (requestTarget.startsWith("http://") || requestTarget.startsWith("https://"))
        {
            java.net.URI uri = java.net.URI.create(requestTarget);
            boolean secure = explicitSecure != null ? explicitSecure : "https".equalsIgnoreCase(uri.getScheme());
            int port = uri.getPort() == -1 ? (secure ? 443 : 80) : uri.getPort();
            return ensureBoundService(HttpRequest.httpRequest(rawRequest), HttpService.httpService(uri.getHost(), port, secure));
        }

        String hostHeader = null;
        for (int index = 1; index < lines.length; index++)
        {
            String line = lines[index];
            if (line == null || line.isBlank())
            {
                break;
            }
            int separator = line.indexOf(':');
            if (separator <= 0)
            {
                continue;
            }
            String name = line.substring(0, separator).trim();
            if ("host".equalsIgnoreCase(name))
            {
                hostHeader = line.substring(separator + 1).trim();
                break;
            }
        }

        if (hostHeader == null || hostHeader.isBlank())
        {
            throw new IllegalArgumentException("rawRequest must include a Host header or targetUrl");
        }

        String host = hostHeader;
        int port = -1;
        if (hostHeader.startsWith("[") && hostHeader.contains("]:"))
        {
            int closeIndex = hostHeader.indexOf(']');
            host = hostHeader.substring(0, closeIndex + 1);
            port = parsePort(hostHeader.substring(closeIndex + 2), -1);
        }
        else
        {
            int colon = hostHeader.lastIndexOf(':');
            if (colon > 0 && hostHeader.indexOf(':') == colon)
            {
                host = hostHeader.substring(0, colon);
                port = parsePort(hostHeader.substring(colon + 1), -1);
            }
        }

        boolean secure = explicitSecure != null ? explicitSecure : isLikelySecurePort(port);
        if (port == -1)
        {
            port = secure ? 443 : 80;
        }
        return ensureBoundService(HttpRequest.httpRequest(rawRequest), HttpService.httpService(host, port, secure));
    }

    private Map<String, Object> mutateOnly(List<HistoryEntry> history, Map<String, Object> arguments, String toolName)
    {
        HistoryEntry entry = findHistory(history, String.valueOf(arguments.get("requestId")));
        HttpRequest request = requestFromEntry(entry);
        HttpService service = request.httpService();
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> mutations = (List<Map<String, Object>>) arguments.get("mutations");
        HttpRequest mutated = mutationEngine.mutate(request, mutations);
        mutated = ensureBoundService(mutated, service);
        policyEngine.checkTarget(toolName, mutated.url(), AccessLevel.OPERATOR, false);
        auditLogger.log(toolName, "mutate", entry.getUrl(), true);
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("original", redactor.redactRequest(request));
        payload.put("mutated", redactor.redactRequest(mutated));
        payload.put("resolvedTarget", describeService(mutated.httpService()));
        return success(toolName, history, payload);
    }

    private Map<String, Object> repeaterCreate(Map<String, Object> arguments, String toolName)
    {
        String rawRequest = String.valueOf(arguments.get("rawRequest"));
        HttpRequest request = rawRequestToHttpRequest(arguments);
        request = ensureBoundService(request, request.httpService());
        request = normalizeForRepeater(rawRequest, request);
        policyEngine.checkTarget(toolName, request.url(), AccessLevel.OPERATOR, false);
        if (burpFacade != null)
        {
            burpFacade.sendToRepeater(request, String.valueOf(arguments.getOrDefault("tabName", "")));
        }
        auditLogger.log(toolName, "send-to-repeater", request.url(), true);
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("sent", true);
        payload.put("resolvedTarget", describeService(request.httpService()));
        return success(toolName, List.of(), payload);
    }

    private Map<String, Object> repeaterFromHistory(List<HistoryEntry> history, String requestId, String tabName, String toolName)
    {
        HistoryEntry entry = findHistory(history, requestId);
        HttpRequest request = requestFromEntry(entry);
        request = ensureBoundService(request, request.httpService());
        request = normalizeForRepeater(entry.getRequestRaw(), request);
        policyEngine.checkTarget(toolName, request.url(), AccessLevel.OPERATOR, false);
        if (burpFacade != null)
        {
            burpFacade.sendToRepeater(request, tabName);
        }
        auditLogger.log(toolName, "send-history-to-repeater", entry.getUrl(), true);
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("sent", true);
        payload.put("requestId", requestId);
        payload.put("resolvedTarget", describeService(request.httpService()));
        return success(toolName, history, payload);
    }

    private Map<String, Object> startScan(List<HistoryEntry> history, String requestId, String toolName)
    {
        HistoryEntry entry = findHistory(history, requestId);
        HttpRequest request = requestFromEntry(entry);
        policyEngine.checkTarget(toolName, request.url(), AccessLevel.ACTIVE_SECURITY, true);
        String taskId = burpFacade == null ? "burp-unavailable" : burpFacade.startAudit(request);
        return success(toolName, history, Map.of("taskId", taskId));
    }

    private Map<String, Object> startBatchScan(List<HistoryEntry> history, Map<String, Object> arguments, String toolName)
    {
        String host = String.valueOf(arguments.getOrDefault("host", ""));
        List<HttpRequest> requests = new ArrayList<>();
        for (HistoryEntry entry : history)
        {
            if (host.isEmpty() || entry.getHost().contains(host))
            {
                HttpRequest request = requestFromEntry(entry);
                policyEngine.checkTarget(toolName, request.url(), AccessLevel.ACTIVE_SECURITY, true);
                requests.add(request);
            }
        }
        String taskId = burpFacade == null ? "burp-unavailable" : burpFacade.startBatchAudit(requests);
        return success(toolName, history, Map.of("taskId", taskId, "requestCount", requests.size()));
    }

    private List<Map<String, Object>> similar(List<HistoryEntry> history, String requestId)
    {
        HistoryEntry entry = findHistory(history, requestId);
        String baseKey = entry.getMethod() + ":" + entry.getUrl().replaceAll("\\d+", "{int}");
        List<Map<String, Object>> result = new ArrayList<>();
        for (HistoryEntry candidate : history)
        {
            String candidateKey = candidate.getMethod() + ":" + candidate.getUrl().replaceAll("\\d+", "{int}");
            if (candidateKey.equals(baseKey))
            {
                result.add(Map.of("id", candidate.getId(), "url", candidate.getUrl(), "statusCode", candidate.getStatusCode()));
            }
        }
        return result;
    }

    private List<Map<String, Object>> flattenParams(Map<String, EndpointAggregate> endpointMap)
    {
        List<Map<String, Object>> result = new ArrayList<>();
        for (EndpointAggregate aggregate : endpointMap.values())
        {
            aggregate.getParams().values().forEach(param -> result.add(Map.of(
                "fingerprintId", aggregate.getFingerprint().toId(),
                "name", param.getName(),
                "location", param.getLocation(),
                "valueType", param.getValueType(),
                "sensitive", param.isSensitive(),
                "examples", param.getExamples()
            )));
        }
        return result;
    }

    private List<Map<String, Object>> authMap(Map<String, EndpointAggregate> endpointMap)
    {
        List<Map<String, Object>> result = new ArrayList<>();
        for (EndpointAggregate aggregate : endpointMap.values())
        {
            result.add(Map.of(
                "fingerprintId", aggregate.getFingerprint().toId(),
                "authContext", aggregate.getFingerprint().getAuthContext(),
                "normalizedPath", aggregate.getFingerprint().getNormalizedPath(),
                "method", aggregate.getFingerprint().getMethod()
            ));
        }
        return result;
    }

    private Map<String, Object> endpointDiff(Map<String, EndpointAggregate> endpointMap, String left, String right)
    {
        EndpointAggregate a = endpointMap.get(left);
        EndpointAggregate b = endpointMap.get(right);
        if (a == null || b == null)
        {
            return Map.of("message", "One or both endpoints were not found");
        }
        return Map.of(
            "leftCount", a.getCount(),
            "rightCount", b.getCount(),
            "leftStatusCodes", a.getStatusCodes(),
            "rightStatusCodes", b.getStatusCodes(),
            "leftParams", a.getParams().keySet(),
            "rightParams", b.getParams().keySet()
        );
    }

    private Map<String, Object> openApiCandidate(Map<String, EndpointAggregate> endpointMap)
    {
        Map<String, Object> paths = new LinkedHashMap<>();
        for (EndpointAggregate aggregate : endpointMap.values())
        {
            Map<String, Object> operation = Map.of(
                "summary", aggregate.getFingerprint().getNormalizedPath(),
                "x-auth-context", aggregate.getFingerprint().getAuthContext(),
                "x-param-schema-hash", aggregate.getFingerprint().getParamSchemaHash(),
                "responses", aggregate.getStatusCodes()
            );
            paths.computeIfAbsent(aggregate.getFingerprint().getNormalizedPath(), ignored -> new LinkedHashMap<String, Object>());
            @SuppressWarnings("unchecked")
            Map<String, Object> pathItem = (Map<String, Object>) paths.get(aggregate.getFingerprint().getNormalizedPath());
            pathItem.put(aggregate.getFingerprint().getMethod().toLowerCase(), operation);
        }
        return Map.of("openapi", "3.1.0", "info", Map.of("title", "Burp-derived API", "version", "0.1.0"), "paths", paths);
    }

    private Map<String, Object> postmanCollection(Map<String, EndpointAggregate> endpointMap)
    {
        List<Map<String, Object>> items = new ArrayList<>();
        for (EndpointAggregate aggregate : endpointMap.values())
        {
            items.add(Map.of(
                "name", aggregate.getFingerprint().toId(),
                "request", Map.of(
                    "method", aggregate.getFingerprint().getMethod(),
                    "url", aggregate.getSeenHosts().isEmpty() ? aggregate.getFingerprint().getNormalizedPath() : "https://" + aggregate.getSeenHosts().iterator().next() + aggregate.getFingerprint().getNormalizedPath()
                )
            ));
        }
        return Map.of("info", Map.of("name", "Burp MCP Collection", "schema", "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"), "item", items);
    }

    private Map<String, Object> reportSummary(List<HistoryEntry> history, Map<String, EndpointAggregate> endpointMap)
    {
        return Map.of(
            "historyCount", history.size(),
            "endpointCount", endpointMap.size(),
            "hosts", history.stream().map(HistoryEntry::getHost).distinct().toList(),
            "auditEvents", auditLogger.recentEvents()
        );
    }

    private Map<String, Object> loginContext(List<HistoryEntry> history)
    {
        List<Map<String, Object>> contexts = new ArrayList<>();
        for (HistoryEntry entry : history)
        {
            String raw = entry.getRequestRaw() == null ? "" : entry.getRequestRaw().toLowerCase();
            if (raw.contains("authorization:") || raw.contains("cookie:"))
            {
                contexts.add(Map.of("requestId", entry.getId(), "url", entry.getUrl(), "host", entry.getHost()));
            }
        }
        return Map.of("candidates", contexts);
    }

    private Map<String, Object> regressionPack(List<HistoryEntry> history, Map<String, Object> arguments)
    {
        @SuppressWarnings("unchecked")
        List<String> ids = (List<String>) arguments.getOrDefault("requestIds", List.of());
        List<HistoryEntry> pack = new ArrayList<>();
        for (String id : ids)
        {
            pack.add(findHistory(history, id));
        }
        return Map.of("requests", pack);
    }

    private List<HistoryEntry> history(List<HistoryEntry> current)
    {
        if (current != null)
        {
            return current;
        }
        return burpFacade == null ? List.of() : burpFacade.proxyHistory();
    }

    private Map<String, EndpointAggregate> endpointMap(Map<String, EndpointAggregate> current, List<HistoryEntry> history)
    {
        if (current != null)
        {
            return current;
        }
        return endpointIndexCache.endpointMap(history);
    }

    private List<HistoryEntry> historyForIndexing()
    {
        return burpFacade == null ? List.of() : burpFacade.proxyHistory();
    }

    private <T> Map<String, Object> paginateList(String toolName, Map<String, Object> arguments, List<T> items)
    {
        int total = items.size();
        int offset = Math.max(0, intArg(arguments, "offset", 0));
        int limit = Math.max(1, Math.min(1000, intArg(arguments, "limit", 100)));
        int fromIndex = Math.min(offset, total);
        int toIndex = Math.min(fromIndex + limit, total);
        Map<String, Object> pageInfo = new LinkedHashMap<>();
        pageInfo.put("tool", toolName);
        pageInfo.put("offset", offset);
        pageInfo.put("limit", limit);
        pageInfo.put("returned", toIndex - fromIndex);
        pageInfo.put("total", total);
        pageInfo.put("hasMore", toIndex < total);
        pageInfo.put("nextOffset", toIndex < total ? toIndex : null);

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("items", new ArrayList<>(items.subList(fromIndex, toIndex)));
        payload.put("pageInfo", pageInfo);
        return payload;
    }

    private List<Map<String, Object>> projectHistoryEntries(List<HistoryEntry> entries, boolean includeRaw)
    {
        List<Map<String, Object>> payload = new ArrayList<>();
        for (HistoryEntry entry : entries)
        {
            payload.add(projectHistoryEntry(entry, includeRaw));
        }
        return payload;
    }

    private Map<String, Object> projectHistoryEntry(HistoryEntry entry, boolean includeRaw)
    {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("id", entry.getId());
        payload.put("timestamp", entry.getTimestamp());
        payload.put("host", entry.getHost());
        payload.put("method", entry.getMethod());
        payload.put("url", entry.getUrl());
        payload.put("statusCode", entry.getStatusCode());
        payload.put("mimeType", entry.getMimeType());
        payload.put("source", entry.getSource());
        if (includeRaw)
        {
            payload.put("requestRaw", entry.getRequestRaw());
            payload.put("responseRaw", entry.getResponseRaw());
        }
        else
        {
            payload.put("requestBytes", byteLength(entry.getRequestRaw()));
            payload.put("responseBytes", byteLength(entry.getResponseRaw()));
        }
        return payload;
    }

    private List<Map<String, Object>> projectEndpointAggregates(List<EndpointAggregate> aggregates, boolean includeSamples, boolean includeRaw)
    {
        List<Map<String, Object>> payload = new ArrayList<>();
        for (EndpointAggregate aggregate : aggregates)
        {
            payload.add(projectEndpointAggregate(aggregate, includeSamples, includeRaw));
        }
        return payload;
    }

    private Map<String, Object> projectEndpointAggregate(EndpointAggregate aggregate, boolean includeSamples, boolean includeRaw)
    {
        if (aggregate == null)
        {
            return null;
        }

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("fingerprintId", aggregate.getFingerprint().toId());
        payload.put("method", aggregate.getFingerprint().getMethod());
        payload.put("normalizedPath", aggregate.getFingerprint().getNormalizedPath());
        payload.put("paramSchemaHash", aggregate.getFingerprint().getParamSchemaHash());
        payload.put("contentType", aggregate.getFingerprint().getContentType());
        payload.put("authContext", aggregate.getFingerprint().getAuthContext());
        payload.put("count", aggregate.getCount());
        payload.put("firstSeen", aggregate.getFirstSeen());
        payload.put("lastSeen", aggregate.getLastSeen());
        payload.put("seenHosts", new ArrayList<>(aggregate.getSeenHosts()));
        payload.put("statusCodes", aggregate.getStatusCodes());
        payload.put("params", projectParams(aggregate));
        payload.put("responseShape", projectResponseShape(aggregate));
        if (includeSamples)
        {
            payload.put("sampleRequests", projectHistoryEntries(aggregate.getSampleRequests(), includeRaw));
        }
        return payload;
    }

    private List<Map<String, Object>> projectParams(EndpointAggregate aggregate)
    {
        List<Map<String, Object>> payload = new ArrayList<>();
        aggregate.getParams().forEach((ignored, descriptor) ->
        {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("name", descriptor.getName());
            row.put("location", descriptor.getLocation());
            row.put("valueType", descriptor.getValueType());
            row.put("sensitive", descriptor.isSensitive());
            row.put("examples", new ArrayList<>(descriptor.getExamples()));
            payload.add(row);
        });
        return payload;
    }

    private Map<String, Object> projectResponseShape(EndpointAggregate aggregate)
    {
        if (aggregate.getResponseShape() == null)
        {
            return null;
        }
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("statusCode", aggregate.getResponseShape().getStatusCode());
        payload.put("contentType", aggregate.getResponseShape().getContentType());
        payload.put("schemaSummary", aggregate.getResponseShape().getSchemaSummary());
        payload.put("errorSignature", aggregate.getResponseShape().getErrorSignature());
        payload.put("keyPaths", new ArrayList<>(aggregate.getResponseShape().getKeyPaths()));
        payload.put("piiFlags", new ArrayList<>(aggregate.getResponseShape().getPiiFlags()));
        return payload;
    }

    private int byteLength(String value)
    {
        return value == null ? 0 : value.getBytes(StandardCharsets.UTF_8).length;
    }

    private boolean isLikelySecurePort(int port)
    {
        return port == 443 || port == 8443 || port == 9443 || port == 4430;
    }

    private int parsePort(String value, int fallback)
    {
        if (value == null || value.isBlank())
        {
            return fallback;
        }
        try
        {
            return Integer.parseInt(value.trim());
        }
        catch (RuntimeException e)
        {
            return fallback;
        }
    }

    private HistoryEntry findHistory(List<HistoryEntry> history, String requestId)
    {
        return history.stream()
            .filter(entry -> entry.getId().equals(requestId))
            .findFirst()
            .orElseThrow(() -> new IllegalArgumentException("History entry not found: " + requestId));
    }

    private HttpRequest requestFromEntry(HistoryEntry entry)
    {
        URI uri = URI.create(entry.getUrl());
        boolean secure = "https".equalsIgnoreCase(uri.getScheme());
        int port = uri.getPort() == -1 ? (secure ? 443 : 80) : uri.getPort();
        HttpService service = HttpService.httpService(uri.getHost(), port, secure);
        try
        {
            HttpRequest request = HttpRequest.httpRequest(entry.getRequestRaw());
            if (request != null)
            {
                return ensureBoundService(request, service);
            }
        }
        catch (RuntimeException ignored)
        {
        }
        return ensureBoundService(HttpRequest.httpRequestFromUrl(entry.getUrl()).withMethod(entry.getMethod()), service);
    }

    private HttpRequest ensureBoundService(HttpRequest request, HttpService fallbackService)
    {
        if (request == null)
        {
            return null;
        }

        HttpService candidate = request.httpService();
        HttpService resolved = candidate != null ? candidate : fallbackService;
        if (resolved == null)
        {
            return request;
        }

        try
        {
            HttpRequest rebound = request.withService(resolved);
            if (rebound != null && rebound.httpService() != null)
            {
                return rebound;
            }
        }
        catch (RuntimeException ignored)
        {
        }

        return request;
    }

    private Map<String, Object> describeService(HttpService service)
    {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("host", service == null ? "" : service.host());
        payload.put("port", service == null ? -1 : service.port());
        payload.put("secure", service != null && service.secure());
        payload.put("configured", service != null);
        return payload;
    }

    private Map<String, Object> describeResponse(burp.api.montoya.http.message.responses.HttpResponse response)
    {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("present", response != null);
        if (response == null)
        {
            payload.put("statusCode", 0);
            payload.put("mimeType", "");
            payload.put("bodyLength", 0);
            return payload;
        }
        payload.put("statusCode", response.statusCode());
        payload.put("mimeType", String.valueOf(response.mimeType()));
        String body = response.bodyToString();
        payload.put("bodyLength", body == null ? 0 : body.length());
        payload.put("headerCount", response.headers() == null ? 0 : response.headers().size());
        return payload;
    }

    private HttpRequest normalizeForRepeater(String rawRequest, HttpRequest request)
    {
        if (request == null)
        {
            return null;
        }
        HttpService service = request.httpService();
        if (service == null)
        {
            return request;
        }

        String[] sections = rawRequest == null ? new String[0] : rawRequest.split("\\r?\\n\\r?\\n", 2);
        String headerBlock = sections.length > 0 ? sections[0] : "";
        String[] originalHeaderLines = headerBlock.isEmpty() ? new String[0] : headerBlock.split("\\r?\\n");

        String path = request.path();
        if (path == null || path.isBlank())
        {
            path = "/";
        }

        List<String> headerLines = new ArrayList<>();
        headerLines.add("Host: " + hostHeaderValue(service));
        for (int index = 1; index < originalHeaderLines.length; index++)
        {
            String line = originalHeaderLines[index];
            if (line == null || line.isBlank())
            {
                continue;
            }
            int separator = line.indexOf(':');
            if (separator <= 0)
            {
                continue;
            }
            String name = line.substring(0, separator).trim();
            String lower = name.toLowerCase(Locale.ROOT);
            if (lower.startsWith(":") || "host".equals(lower) || "content-length".equals(lower))
            {
                continue;
            }
            headerLines.add(line);
        }

        String body = sections.length > 1 ? sections[1] : request.bodyToString();
        StringBuilder builder = new StringBuilder();
        builder.append(request.method()).append(' ').append(path).append(" HTTP/1.1\r\n");
        builder.append(String.join("\r\n", headerLines));
        if (body != null && !body.isEmpty())
        {
            builder.append("\r\nContent-Length: ").append(body.getBytes(StandardCharsets.UTF_8).length);
        }
        builder.append("\r\n");
        builder.append("\r\n");
        if (body != null && !body.isEmpty())
        {
            builder.append(body);
        }

        return ensureBoundService(HttpRequest.httpRequest(builder.toString()), service);
    }

    private String hostHeaderValue(HttpService service)
    {
        boolean defaultPort = service.secure() ? service.port() == 443 : service.port() == 80;
        return defaultPort ? service.host() : service.host() + ":" + service.port();
    }

    private void enforceAuth(HttpExchange exchange)
    {
        String configuredToken = runtimeSettings.getAuthToken();
        if (configuredToken == null || configuredToken.trim().isEmpty())
        {
            return;
        }

        String headerToken = exchange.getRequestHeaders().getFirst("X-Burp-MCP-Token");
        if (configuredToken.equals(headerToken))
        {
            return;
        }

        String authorization = exchange.getRequestHeaders().getFirst("Authorization");
        if (authorization != null && authorization.startsWith("Bearer "))
        {
            String bearerToken = authorization.substring("Bearer ".length()).trim();
            if (configuredToken.equals(bearerToken))
            {
                return;
            }
        }

        throw new IllegalStateException("Missing or invalid MCP auth token");
    }

    private String classifyError(String scope, Exception e, String message)
    {
        String lower = message == null ? "" : message.toLowerCase();
        if (e instanceof JsonRpcException)
        {
            if (lower.contains("session"))
            {
                return "session";
            }
            if (lower.contains("initialize"))
            {
                return "initialize";
            }
            if (lower.contains("unsupported mcp method"))
            {
                return "protocol";
            }
            return "jsonrpc";
        }
        if (lower.contains("auth token"))
        {
            return "auth";
        }
        if (lower.contains("access denied") || lower.contains("confirm=true"))
        {
            return "authorization";
        }
        if (lower.contains("production scan") || lower.contains("allowlist"))
        {
            return "policy";
        }
        if (lower.contains("history entry not found"))
        {
            return "not_found";
        }
        if (lower.contains("timeout"))
        {
            return "timeout";
        }
        if (lower.contains("protocol"))
        {
            return "protocol";
        }
        return scope;
    }

    private Map<String, Object> bridgeStatus()
    {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("initialized", initialized);
        payload.put("sessionActive", sessionId != null && !sessionId.isEmpty());
        payload.put("bind", config.getBindHost() + ":" + config.getBindPort());
        payload.put("lastMethod", lastMethod);
        payload.put("lastRequestEpochMs", lastRequestEpochMs);
        payload.put("lastError", lastError);
        payload.put("recentErrors", new ArrayList<Map<String, Object>>(recentErrors));
        payload.put("recentCalls", recentCallLogs());
        payload.put("runtime", Map.of(
            "defaultAccessLevel", runtimeSettings.getDefaultAccessLevel().name(),
            "requireOperatorConfirm", runtimeSettings.isRequireOperatorConfirm(),
            "requireActiveConfirm", runtimeSettings.isRequireActiveConfirm(),
            "httpTimeoutMs", runtimeSettings.getHttpTimeoutMs(),
            "historyCacheTtlMs", runtimeSettings.getHistoryCacheTtlMs(),
            "historyMaxEntries", runtimeSettings.getHistoryMaxEntries(),
            "replayRetryCount", runtimeSettings.getReplayRetryCount(),
            "blockProductionScans", runtimeSettings.isBlockProductionScans(),
            "allowedHostsConfigured", !runtimeSettings.getAllowedHosts().trim().isEmpty(),
            "indexDbDirectoryOverride", runtimeSettings.getIndexDbDirectory()
        ));
        payload.put("index", endpointIndexCache.status());
        payload.put("database", endpointIndexStore.status());
        payload.put("logFile", logFilePath());
        payload.put("burp", burpFacade == null ? Map.of("available", false) : burpFacade.status());
        payload.put("auditLogSize", auditLogger.recentEvents().size());
        payload.put("callLogSize", recentCalls.size());
        return payload;
    }

    private Map<String, Object> bridgeHealth()
    {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("ok", true);
        payload.put("server", Map.of(
            "name", "burp-mcp-bridge",
            "version", "0.1.0",
            "initialized", initialized,
            "sessionActive", sessionId != null && !sessionId.isEmpty(),
            "lastMethod", lastMethod,
            "lastRequestEpochMs", lastRequestEpochMs,
            "lastError", lastError
        ));
        payload.put("runtime", Map.of(
            "httpTimeoutMs", runtimeSettings.getHttpTimeoutMs(),
            "historyCacheTtlMs", runtimeSettings.getHistoryCacheTtlMs(),
            "historyMaxEntries", runtimeSettings.getHistoryMaxEntries(),
            "replayRetryCount", runtimeSettings.getReplayRetryCount(),
            "indexDbDirectoryOverride", runtimeSettings.getIndexDbDirectory()
        ));
        payload.put("index", endpointIndexCache.status());
        payload.put("database", endpointIndexStore.status());
        payload.put("logFile", logFilePath());
        payload.put("burp", burpFacade == null ? Map.of("available", false) : burpFacade.status());
        return payload;
    }

    private Map<String, Object> envelope(Object id, Object result)
    {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("jsonrpc", "2.0");
        payload.put("result", result);
        payload.put("id", id);
        return payload;
    }

    private Map<String, Object> errorEnvelope(int code, String message, Object id)
    {
        Map<String, Object> error = new LinkedHashMap<>();
        error.put("code", code);
        error.put("message", message);

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("jsonrpc", "2.0");
        payload.put("error", error);
        payload.put("id", id);
        return payload;
    }

    private List<Map<String, Object>> toolDefinitions()
    {
        return List.of(
            tool("history.search", "Search Burp proxy history", true, false, historySearchSchema()),
            tool("history.get", "Get one request/response pair by bridge history id", true, false, idSchema("id", "History entry id")),
            tool("history.similar", "Find similar requests after normalization", true, false, idSchema("id", "History entry id")),
            tool("scope.list", "List in-scope hosts inferred from Burp scope and captured traffic", true, false, emptySchema()),
            tool("issues.list", "List Burp Scanner issues already present in the site map", true, false, paginationOnlySchema()),
            tool("bridge.status", "Show MCP bridge health, Burp cache state, and runtime reliability settings", true, false, emptySchema()),
            tool("endpoints.list", "List de-duplicated endpoints", true, false, endpointsListSchema()),
            tool("endpoints.get", "Get one endpoint aggregate by fingerprintId", true, false, idSchema("fingerprintId", "Endpoint fingerprint id")),
            tool("endpoints.diff", "Compare two endpoint aggregates", true, false, endpointDiffSchema()),
            tool("params.list", "List observed parameters across endpoint aggregates", true, false, paginationOnlySchema()),
            tool("auth.map", "Summarize authentication context per endpoint", true, false, paginationOnlySchema()),
            tool("request.replay", "Replay a captured request through Burp HTTP stack", false, true, requestReplaySchema()),
            tool("request.send", "Send a raw or mutated request through Burp HTTP stack", false, true, requestSendSchema()),
            tool("request.mutate", "Mutate an existing request without sending it", false, false, requestMutateSchema()),
            tool("repeater.create_tab", "Open a request in Burp Repeater", false, true, repeaterCreateSchema()),
            tool("repeater.from_history", "Send a captured request to Burp Repeater", false, true, repeaterFromHistorySchema()),
            tool("scan.passive_analyze", "Run lightweight passive checks against one captured exchange", true, false, idSchema("requestId", "History request id")),
            tool("scan.active_start", "Start a Burp active audit for one request", false, true, scanActiveStartSchema()),
            tool("scan.batch_start", "Start a batch Burp active audit", false, true, scanBatchStartSchema()),
            tool("scan.status", "Get Burp scan status", true, false, idSchema("taskId", "Scan task id")),
            tool("scan.stop", "Stop a Burp scan", false, true, scanStopSchema()),
            tool("export.openapi_candidate", "Generate an OpenAPI candidate from aggregated endpoints", true, false, emptySchema()),
            tool("export.collection", "Generate a Postman-like collection from aggregated endpoints", true, false, emptySchema()),
            tool("report.summary", "Generate a high-level traffic and endpoint summary", true, false, emptySchema()),
            tool("workflow.capture_login_context", "Capture likely login/session-bearing requests", false, false, workflowCaptureSchema()),
            tool("workflow.regression_pack", "Bundle selected requests into a replay pack", false, false, regressionPackSchema())
        );
    }

    private Map<String, Object> tool(String name, String description, boolean readOnly, boolean destructive, Map<String, Object> inputSchema)
    {
        return Map.of(
            "name", name,
            "description", description,
            "inputSchema", inputSchema,
            "annotations", Map.of(
                "title", name,
                "readOnlyHint", readOnly,
                "destructiveHint", destructive,
                "idempotentHint", !destructive,
                "openWorldHint", false
            )
        );
    }

    private Map<String, Object> emptySchema()
    {
        return Map.of("type", "object", "properties", Collections.emptyMap(), "additionalProperties", true);
    }

    private Map<String, Object> paginationOnlySchema()
    {
        return objectSchema(
            Map.of(
                "offset", integerSchema("Pagination offset, default 0"),
                "limit", integerSchema("Pagination limit, default 100, max 1000"),
                "accessLevel", accessLevelSchema()
            ),
            Collections.emptyList()
        );
    }

    private Map<String, Object> idSchema(String fieldName, String description)
    {
        return objectSchema(
            Map.of(
                fieldName, stringSchema(description),
                "accessLevel", accessLevelSchema(),
                "confirm", booleanSchema("Optional explicit confirmation flag")
            ),
            List.of(fieldName)
        );
    }

    private Map<String, Object> historySearchSchema()
    {
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("host", stringSchema("Filter by host substring"));
        properties.put("method", stringSchema("HTTP method, e.g. GET or POST"));
        properties.put("pathLike", stringSchema("Substring match against URL"));
        properties.put("status", integerSchema("Filter by HTTP status code"));
        properties.put("contentType", stringSchema("Filter by response content type substring"));
        properties.put("source", stringSchema("Filter by source such as proxy/repeater/scanner"));
        properties.put("sinceEpochMs", integerSchema("Only include entries at or after this epoch milliseconds timestamp"));
        properties.put("untilEpochMs", integerSchema("Only include entries at or before this epoch milliseconds timestamp"));
        properties.put("sortBy", stringSchema("Sort field: timestamp, status, host, method, url"));
        properties.put("sortDir", stringSchema("Sort direction: asc or desc"));
        properties.put("includeRaw", booleanSchema("Include full raw request and response bodies in list output. Default false for stability."));
        properties.put("offset", integerSchema("Pagination offset, default 0"));
        properties.put("limit", integerSchema("Pagination limit, default 100, max 1000"));
        properties.put("accessLevel", accessLevelSchema());
        return objectSchema(
            properties,
            Collections.emptyList()
        );
    }

    private Map<String, Object> endpointsListSchema()
    {
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("host", stringSchema("Optional host filter"));
        properties.put("pathLike", stringSchema("Optional URL/path substring filter"));
        properties.put("method", stringSchema("Optional HTTP method filter"));
        properties.put("authContext", stringSchema("Optional auth context filter"));
        properties.put("page", integerSchema("Reserved legacy pagination field"));
        properties.put("sortBy", stringSchema("Sort field: lastSeen, firstSeen, count, method, path"));
        properties.put("sortDir", stringSchema("Sort direction: asc or desc"));
        properties.put("offset", integerSchema("Pagination offset, default 0"));
        properties.put("limit", integerSchema("Pagination limit, default 100, max 1000"));
        properties.put("includeSamples", booleanSchema("Whether to include representative samples"));
        properties.put("includeRaw", booleanSchema("Whether to include raw request/response bodies inside sample requests. Default false for stability."));
        properties.put("accessLevel", accessLevelSchema());
        return objectSchema(
            properties,
            Collections.emptyList()
        );
    }

    private Map<String, Object> endpointDiffSchema()
    {
        return objectSchema(
            Map.of(
                "left", stringSchema("Left fingerprint id"),
                "right", stringSchema("Right fingerprint id"),
                "accessLevel", accessLevelSchema()
            ),
            List.of("left", "right")
        );
    }

    private Map<String, Object> requestReplaySchema()
    {
        return objectSchema(
            Map.of(
                "requestId", stringSchema("History request id"),
                "accessLevel", accessLevelSchema(),
                "confirm", booleanSchema("Set true unless Burp panel disables confirm")
            ),
            List.of("requestId")
        );
    }

    private Map<String, Object> requestSendSchema()
    {
        return objectSchema(
            Map.of(
                "rawRequest", stringSchema("Full raw HTTP request"),
                "targetUrl", stringSchema("Optional absolute target URL used to derive HttpService for raw requests"),
                "secure", booleanSchema("Optional override for whether the raw request target should use TLS"),
                "mutations", mutationsArraySchema(),
                "accessLevel", accessLevelSchema(),
                "confirm", booleanSchema("Set true unless Burp panel disables confirm")
            ),
            List.of("rawRequest")
        );
    }

    private Map<String, Object> requestMutateSchema()
    {
        return objectSchema(
            Map.of(
                "requestId", stringSchema("History request id"),
                "mutations", mutationsArraySchema(),
                "accessLevel", accessLevelSchema(),
                "confirm", booleanSchema("Optional explicit confirmation flag")
            ),
            List.of("requestId", "mutations")
        );
    }

    private Map<String, Object> repeaterCreateSchema()
    {
        return objectSchema(
            Map.of(
                "rawRequest", stringSchema("Full raw HTTP request"),
                "targetUrl", stringSchema("Optional absolute target URL used to derive HttpService for raw requests"),
                "secure", booleanSchema("Optional override for whether the raw request target should use TLS"),
                "tabName", stringSchema("Optional Burp Repeater tab name"),
                "accessLevel", accessLevelSchema(),
                "confirm", booleanSchema("Set true unless Burp panel disables confirm")
            ),
            List.of("rawRequest")
        );
    }

    private Map<String, Object> repeaterFromHistorySchema()
    {
        return objectSchema(
            Map.of(
                "requestId", stringSchema("History request id"),
                "tabName", stringSchema("Optional Burp Repeater tab name"),
                "accessLevel", accessLevelSchema(),
                "confirm", booleanSchema("Set true unless Burp panel disables confirm")
            ),
            List.of("requestId")
        );
    }

    private Map<String, Object> scanActiveStartSchema()
    {
        return objectSchema(
            Map.of(
                "requestId", stringSchema("History request id"),
                "scanProfile", stringSchema("Reserved field for future scan profile selection"),
                "rateLimitPolicy", stringSchema("Reserved field for future rate limiting policy"),
                "accessLevel", accessLevelSchema(),
                "confirm", booleanSchema("Set true unless Burp panel disables confirm")
            ),
            List.of("requestId")
        );
    }

    private Map<String, Object> scanBatchStartSchema()
    {
        return objectSchema(
            Map.of(
                "host", stringSchema("Optional host filter for requests to scan"),
                "accessLevel", accessLevelSchema(),
                "confirm", booleanSchema("Set true unless Burp panel disables confirm")
            ),
            Collections.emptyList()
        );
    }

    private Map<String, Object> scanStopSchema()
    {
        return objectSchema(
            Map.of(
                "taskId", stringSchema("Scan task id"),
                "accessLevel", accessLevelSchema(),
                "confirm", booleanSchema("Set true unless Burp panel disables confirm")
            ),
            List.of("taskId")
        );
    }

    private Map<String, Object> workflowCaptureSchema()
    {
        return objectSchema(
            Map.of(
                "accessLevel", accessLevelSchema(),
                "confirm", booleanSchema("Optional explicit confirmation flag")
            ),
            Collections.emptyList()
        );
    }

    private Map<String, Object> regressionPackSchema()
    {
        return objectSchema(
            Map.of(
                "requestIds", Map.of(
                    "type", "array",
                    "description", "History request ids to include",
                    "items", Map.of("type", "string")
                ),
                "accessLevel", accessLevelSchema(),
                "confirm", booleanSchema("Optional explicit confirmation flag")
            ),
            List.of("requestIds")
        );
    }

    private Map<String, Object> mutationsArraySchema()
    {
        return Map.of(
            "type", "array",
            "description", "Mutation operations to apply in order",
            "items", objectSchema(
                Map.of(
                    "op", Map.of(
                        "type", "string",
                        "description", "Mutation operation",
                        "enum", List.of("set-header", "set-parameter", "set-body", "set-method")
                    ),
                    "name", stringSchema("Header or parameter name"),
                    "value", stringSchema("New value"),
                    "type", Map.of(
                        "type", "string",
                        "description", "Parameter type for set-parameter",
                        "enum", List.of("URL", "BODY", "COOKIE", "XML", "XML_ATTRIBUTE", "MULTIPART_ATTRIBUTE", "JSON")
                    )
                ),
                List.of("op", "value")
            )
        );
    }

    private Map<String, Object> accessLevelSchema()
    {
        return Map.of(
            "type", "string",
            "description", "Requested privilege level. If omitted, Burp panel default is used.",
            "enum", List.of("READ_ONLY", "OPERATOR", "ACTIVE_SECURITY")
        );
    }

    private Map<String, Object> stringSchema(String description)
    {
        return Map.of("type", "string", "description", description);
    }

    private Map<String, Object> integerSchema(String description)
    {
        return Map.of("type", "integer", "description", description);
    }

    private Map<String, Object> booleanSchema(String description)
    {
        return Map.of("type", "boolean", "description", description);
    }

    private Map<String, Object> objectSchema(Map<String, Object> properties, List<String> required)
    {
        return Map.of(
            "type", "object",
            "properties", properties,
            "required", required,
            "additionalProperties", true
        );
    }

    private AccessLevel parseAccessLevel(Object value)
    {
        if (value == null)
        {
            return null;
        }
        return AccessLevel.valueOf(String.valueOf(value).trim().toUpperCase().replace('-', '_'));
    }

    private int intArg(Map<String, Object> arguments, String key, int defaultValue)
    {
        Object value = arguments.get(key);
        if (value == null)
        {
            return defaultValue;
        }
        return Integer.parseInt(String.valueOf(value));
    }

    private String stringArg(Map<String, Object> arguments, String key)
    {
        Object value = arguments.get(key);
        return value == null ? null : String.valueOf(value);
    }

    private boolean booleanArg(Map<String, Object> arguments, String key, boolean defaultValue)
    {
        Object value = arguments.get(key);
        if (value == null)
        {
            return defaultValue;
        }
        return Boolean.parseBoolean(String.valueOf(value));
    }

    private String safeJson(Object value)
    {
        try
        {
            return new String(Jsons.writeBytes(value), StandardCharsets.UTF_8);
        }
        catch (IOException e)
        {
            throw new IllegalStateException("Unable to serialize MCP response", e);
        }
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> castMap(Object value)
    {
        if (value == null)
        {
            return Map.of();
        }
        return (Map<String, Object>) value;
    }

    private interface JsonResponder
    {
        Object respond(HttpExchange exchange) throws IOException;
    }

    private final class JsonHandler implements HttpHandler
    {
        private final JsonResponder responder;

        private JsonHandler(JsonResponder responder)
        {
            this.responder = responder;
        }

        @Override
        public void handle(HttpExchange exchange) throws IOException
        {
            beginRequestLog(exchange);
            long startedAt = System.currentTimeMillis();
            byte[] bytes = new byte[0];
            int code = 200;
            String contentType = "application/json; charset=utf-8";
            Map<String, String> extraHeaders = new LinkedHashMap<String, String>();
            boolean logFinalized = false;
            try
            {
                Object payload = responder.respond(exchange);
                if (payload instanceof ResponsePayload)
                {
                    ResponsePayload responsePayload = (ResponsePayload) payload;
                    code = responsePayload.status;
                    bytes = responsePayload.body;
                    contentType = responsePayload.contentType;
                    extraHeaders.putAll(responsePayload.headers);
                }
                else if (payload == null)
                {
                    code = 202;
                }
                else
                {
                    bytes = Jsons.writeBytes(payload);
                }
            }
            catch (JsonRpcException e)
            {
                noteError("jsonrpc", e);
                code = 200;
                Object responseId = e.id != null ? e.id : currentRequestId.get();
                bytes = Jsons.writeBytes(errorEnvelope(e.code, e.getMessage(), responseId));
            }
            catch (Exception e)
            {
                noteError("http", e);
                code = 200;
                bytes = Jsons.writeBytes(errorEnvelope(-32603, e.getMessage(), currentRequestId.get()));
            }
            try
            {
                exchange.getResponseHeaders().set("Content-Type", contentType);
                exchange.getResponseHeaders().set("MCP-Protocol-Version", "2025-06-18");
                for (Map.Entry<String, String> entry : extraHeaders.entrySet())
                {
                    exchange.getResponseHeaders().set(entry.getKey(), entry.getValue());
                }
                exchange.sendResponseHeaders(code, bytes.length);
                if (bytes.length > 0)
                {
                    exchange.getResponseBody().write(bytes);
                }
                finalizeRequestLog(code, true, System.currentTimeMillis() - startedAt, bytes.length, null);
                logFinalized = true;
            }
            catch (IOException e)
            {
                noteError("transport", e);
                appendRequestLog("transportPhase", "sendResponse");
                appendRequestLog("transportException", e.getClass().getSimpleName());
                if (!logFinalized)
                {
                    finalizeRequestLog(code, false, System.currentTimeMillis() - startedAt, bytes.length, e.getMessage());
                    logFinalized = true;
                }
                throw e;
            }
            finally
            {
                if (!logFinalized)
                {
                    finalizeRequestLog(code, false, System.currentTimeMillis() - startedAt, bytes.length, "response not fully sent");
                }
                exchange.close();
            }
        }
    }

    private static final class ResponsePayload
    {
        private final int status;
        private final String contentType;
        private final byte[] body;
        private final Map<String, String> headers;

        private ResponsePayload(int status, String contentType, byte[] body, Map<String, String> headers)
        {
            this.status = status;
            this.contentType = contentType;
            this.body = body;
            this.headers = headers;
        }
    }

    private void ensureInitialized(HttpExchange exchange)
    {
        if (!initialized)
        {
            initialized = true;
        }
        if (sessionId != null)
        {
            String requestSessionId = exchange.getRequestHeaders().getFirst("Mcp-Session-Id");
            if (requestSessionId == null || requestSessionId.isBlank())
            {
                return;
            }
            if (!sessionId.equals(requestSessionId))
            {
                throw new JsonRpcException(-32001, "Missing or invalid Mcp-Session-Id");
            }
        }
    }

    private String negotiateProtocolVersion(Map<String, Object> params)
    {
        Object requested = params.get("protocolVersion");
        if (requested == null)
        {
            return "2025-06-18";
        }
        String version = String.valueOf(requested);
        if ("2025-06-18".equals(version) || "2025-03-26".equals(version) || "2024-11-05".equals(version))
        {
            return version;
        }
        return "2025-06-18";
    }

    private Map<String, Object> protocolInfo()
    {
        return Map.of(
            "name", "burp-mcp-bridge",
            "transport", "http",
            "endpoint", "/mcp",
            "healthEndpoint", "/health",
            "protocolVersions", List.of("2025-06-18", "2025-03-26", "2024-11-05"),
            "supports", Map.of(
                "initialize", true,
                "tools", true,
                "resources", false,
                "prompts", false,
                "streaming", false
            )
        );
    }

    private ResponsePayload responseForRequest(HttpExchange exchange, Object payload) throws IOException
    {
        return jsonResponse(200, payload, sessionHeaders(protocolVersionFromRequest(exchange)));
    }

    private ResponsePayload jsonResponse(int status, Object payload, Map<String, String> headers) throws IOException
    {
        byte[] body = payload == null ? new byte[0] : Jsons.writeBytes(payload);
        return new ResponsePayload(status, "application/json; charset=utf-8", body, headers);
    }

    private Map<String, String> sessionHeaders(String protocolVersion)
    {
        Map<String, String> headers = new LinkedHashMap<String, String>();
        headers.put("MCP-Protocol-Version", protocolVersion == null ? "2025-06-18" : protocolVersion);
        if (sessionId != null && !sessionId.isEmpty())
        {
            headers.put("Mcp-Session-Id", sessionId);
        }
        return headers;
    }

    private void validateOrigin(HttpExchange exchange)
    {
        String origin = exchange.getRequestHeaders().getFirst("Origin");
        if (origin == null || origin.trim().isEmpty())
        {
            return;
        }
        if (origin.startsWith("http://127.0.0.1")
            || origin.startsWith("http://localhost")
            || origin.startsWith("https://127.0.0.1")
            || origin.startsWith("https://localhost"))
        {
            return;
        }
        throw new IllegalStateException("Rejected Origin header");
    }

    private void validateProtocolVersion(HttpExchange exchange)
    {
        String version = exchange.getRequestHeaders().getFirst("MCP-Protocol-Version");
        if (version == null || version.trim().isEmpty())
        {
            return;
        }
        if (!Arrays.asList("2025-06-18", "2025-03-26", "2024-11-05").contains(version))
        {
            throw new IllegalStateException("Unsupported MCP-Protocol-Version: " + version);
        }
    }

    private String protocolVersionFromRequest(HttpExchange exchange)
    {
        String version = exchange.getRequestHeaders().getFirst("MCP-Protocol-Version");
        return (version == null || version.trim().isEmpty()) ? "2025-06-18" : version;
    }

    private static final class JsonRpcException extends RuntimeException
    {
        private final int code;
        private final Object id;

        private JsonRpcException(int code, String message)
        {
            this(code, message, null);
        }

        private JsonRpcException(int code, String message, Object id)
        {
            super(message);
            this.code = code;
            this.id = id;
        }
    }
}
