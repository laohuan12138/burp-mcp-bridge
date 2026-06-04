package com.gq.burp.mcp.bridge;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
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
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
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
    private volatile String currentBindHost;
    private volatile boolean initialized;
    private volatile String sessionId;
    private volatile String lastMethod = "";
    private volatile long lastRequestEpochMs;
    private volatile String lastError = "";
    private final List<Map<String, Object>> recentErrors = Collections.synchronizedList(new ArrayList<Map<String, Object>>());
    private final List<Map<String, Object>> recentCalls = Collections.synchronizedList(new ArrayList<Map<String, Object>>());
    private final Map<String, OobScanRun> oobScanRuns = Collections.synchronizedMap(new LinkedHashMap<String, OobScanRun>());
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
        this.currentBindHost = PluginConfig.normalizeBindHost(runtimeSettings.getBindHost());
    }

    public synchronized void start()
    {
        startHttpServer(currentBindHost);
        startIndexRefreshLoop();
    }

    public synchronized Map<String, Object> rebind(String bindHost)
    {
        String normalizedHost = PluginConfig.normalizeBindHost(bindHost);
        runtimeSettings.setBindHost(normalizedHost);
        if (Objects.equals(currentBindHost, normalizedHost) && server != null)
        {
            return bridgeStatus();
        }
        stopHttpServer();
        startHttpServer(normalizedHost);
        return bridgeStatus();
    }

    public synchronized void stop()
    {
        stopHttpServer();
        if (indexExecutor != null)
        {
            indexExecutor.shutdownNow();
            indexExecutor = null;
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
            if (!isAllowedClient(exchange))
            {
                throw new IllegalStateException(clientRejectionMessage(exchange));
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
        if (!isAllowedClient(exchange))
        {
            throw new IllegalStateException(clientRejectionMessage(exchange));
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
            case "collaborator.generate_payload":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.ACTIVE_SECURITY, true);
                return success(toolName, List.of(), collaboratorGenerate(arguments));
            case "collaborator.sessions":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.READ_ONLY, false);
                return success(toolName, List.of(), paginateList(
                    toolName,
                    arguments,
                    burpFacade == null ? List.of() : burpFacade.collaboratorSessions()
                ));
            case "collaborator.poll":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.READ_ONLY, false);
                return success(toolName, List.of(), collaboratorPoll(arguments));
            case "entity.map":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.READ_ONLY, false);
                history = history(history);
                endpointMap = endpointMap(endpointMap, history);
                return success(toolName, history, paginateList(
                    toolName,
                    arguments,
                    entityMap(endpointMap, arguments)
                ));
            case "request.replay":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.OPERATOR, true);
                history = history(history);
                return replayFromHistory(history, String.valueOf(arguments.get("requestId")), toolName);
            case "request.send":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.OPERATOR, true);
                history = history(history);
                return sendRawOrMutated(history, arguments, toolName);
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
            case "scan.oob_start":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.ACTIVE_SECURITY, true);
                history = history(history);
                return startOobScan(history, arguments, toolName);
            case "scan.batch_start":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.ACTIVE_SECURITY, true);
                history = history(history);
                return startBatchScan(history, arguments, toolName);
            case "scan.status":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.READ_ONLY, false);
                return success(toolName, List.of(), burpFacade == null ? Map.of("message", "Burp unavailable") : burpFacade.taskStatus(String.valueOf(arguments.get("taskId"))));
            case "scan.oob_status":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.READ_ONLY, false);
                return success(toolName, List.of(), collaboratorPoll(arguments));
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
            case "workflow.request_chain":
                policyEngine.checkToolAccess(context, toolName, AccessLevel.READ_ONLY, false);
                history = history(history);
                return success(toolName, history, requestChain(history, arguments));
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

    private Map<String, Object> sendRawOrMutated(List<HistoryEntry> history, Map<String, Object> arguments, String toolName)
    {
        HttpRequest request;
        HttpService service;
        if (arguments.containsKey("rawRequest"))
        {
            request = rawRequestToHttpRequest(arguments);
            service = request.httpService();
        }
        else if (arguments.containsKey("requestId"))
        {
            HistoryEntry entry = findHistory(history, String.valueOf(arguments.get("requestId")));
            request = requestFromEntry(entry);
            service = request.httpService();
        }
        else
        {
            throw new IllegalArgumentException("request.send requires rawRequest or requestId");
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

    private Map<String, Object> startOobScan(List<HistoryEntry> history, Map<String, Object> arguments, String toolName)
    {
        if (burpFacade == null)
        {
            return success(toolName, history, Map.of("message", "Burp unavailable"));
        }

        HistoryEntry entry = findHistory(history, String.valueOf(arguments.get("requestId")));
        HttpRequest baseRequest = requestFromEntry(entry);
        policyEngine.checkTarget(toolName, baseRequest.url(), AccessLevel.ACTIVE_SECURITY, true);

        String baseLabel = defaultIfBlank(stringArg(arguments, "label"), "oob-" + entry.getId());
        String customData = stringArg(arguments, "customData");
        boolean withoutServerLocation = booleanArg(arguments, "withoutServerLocation", false);
        String injectionMode = defaultIfBlank(stringArg(arguments, "injectionMode"), "append");
        List<String> requestedNames = stringListArg(arguments, "parameterNames");
        List<String> requestedTypes = stringListArg(arguments, "parameterTypes");
        String oobScanId = "oob-" + UUID.randomUUID();

        List<Map<String, Object>> dispatched = new ArrayList<>();
        List<OobDispatchRecord> records = new ArrayList<>();
        int dispatchIndex = 0;
        for (ParsedHttpParameter parameter : baseRequest.parameters())
        {
            if (!matchesOobParameterSelection(parameter, requestedNames, requestedTypes))
            {
                continue;
            }

            String dispatchId = oobScanId + "-dispatch-" + dispatchIndex;
            String sessionLabel = buildOobDispatchLabel(baseLabel, parameter, dispatchIndex);
            String sessionCustomData = buildOobDispatchCustomData(customData, entry, parameter, dispatchId);
            Map<String, Object> session = burpFacade.createCollaboratorSession(
                sessionLabel,
                sessionCustomData,
                withoutServerLocation
            );
            String payload = String.valueOf(session.get("payload"));
            String mutatedValue = mutateParameterValue(parameter.value(), payload, injectionMode);
            HttpRequest mutated = baseRequest.withUpdatedParameters(
                burp.api.montoya.http.message.params.HttpParameter.parameter(
                    parameter.name(),
                    mutatedValue,
                    parameter.type()
                )
            );
            mutated = ensureBoundService(mutated, baseRequest.httpService());

            Map<String, Object> injection = new LinkedHashMap<>();
            injection.put("dispatchId", dispatchId);
            injection.put("name", parameter.name());
            injection.put("type", parameter.type().toString());
            injection.put("originalValue", truncateForReport(parameter.value(), 120));
            injection.put("mutatedValue", truncateForReport(mutatedValue, 160));
            HttpRequestResponse response = burpFacade.replay(mutated);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("dispatchId", dispatchId);
            row.put("session", session);
            row.put("payload", payload);
            row.put("request", redactor.redactRequest(mutated));
            row.put("responseMeta", describeResponse(response == null ? null : response.response()));
            row.put("resolvedTarget", describeService(mutated.httpService()));
            row.put("injection", injection);
            dispatched.add(row);
            records.add(new OobDispatchRecord(
                dispatchId,
                String.valueOf(session.get("sessionId")),
                payload,
                parameter.name(),
                parameter.type().toString(),
                mutated.url()
            ));
            dispatchIndex++;
        }

        if (dispatched.isEmpty())
        {
            throw new IllegalArgumentException("No injectable parameters matched for OOB scan");
        }

        auditLogger.log(toolName, "oob-start", entry.getUrl(), true);
        OobScanRun run = new OobScanRun(
            oobScanId,
            entry.getId(),
            entry.getUrl(),
            java.time.Instant.now(),
            injectionMode,
            records
        );
        oobScanRuns.put(oobScanId, run);

        Map<String, Object> payloadMap = new LinkedHashMap<>();
        payloadMap.put("oobScanId", oobScanId);
        payloadMap.put("requestId", entry.getId());
        payloadMap.put("seedUrl", entry.getUrl());
        payloadMap.put("label", baseLabel);
        payloadMap.put("injectionMode", injectionMode);
        payloadMap.put("dispatchCount", dispatched.size());
        payloadMap.put("sessions", describeOobScanSessions(run));
        payloadMap.put("dispatches", dispatched);
        return success(toolName, history, payloadMap);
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

    private Map<String, Object> collaboratorGenerate(Map<String, Object> arguments)
    {
        if (burpFacade == null)
        {
            return Map.of("message", "Burp unavailable");
        }
        String label = stringArg(arguments, "label");
        String customData = stringArg(arguments, "customData");
        boolean withoutServerLocation = booleanArg(arguments, "withoutServerLocation", false);
        return burpFacade.createCollaboratorSession(label, customData, withoutServerLocation);
    }

    private Map<String, Object> collaboratorPoll(Map<String, Object> arguments)
    {
        if (burpFacade == null)
        {
            return Map.of("message", "Burp unavailable");
        }
        String oobScanId = stringArg(arguments, "oobScanId");
        if (oobScanId != null && !oobScanId.isBlank())
        {
            return oobScanStatus(oobScanId, stringArg(arguments, "payload"));
        }
        String sessionId = stringArg(arguments, "sessionId");
        if (sessionId == null || sessionId.isBlank())
        {
            throw new IllegalArgumentException("sessionId or oobScanId is required");
        }
        return burpFacade.collaboratorPoll(
            sessionId,
            stringArg(arguments, "payload")
        );
    }

    private Map<String, Object> oobScanStatus(String oobScanId, String payloadFilter)
    {
        OobScanRun run = oobScanRuns.get(oobScanId);
        if (run == null)
        {
            throw new IllegalArgumentException("Unknown OOB scan id: " + oobScanId);
        }

        List<Map<String, Object>> sessions = new ArrayList<>();
        int totalNewCount = 0;
        int totalInteractionCount = 0;
        for (OobDispatchRecord record : run.dispatches())
        {
            Map<String, Object> sessionResult = burpFacade.collaboratorPoll(record.sessionId(), payloadFilter);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("dispatchId", record.dispatchId());
            row.put("parameterName", record.parameterName());
            row.put("parameterType", record.parameterType());
            row.put("payload", record.payload());
            row.put("url", record.url());
            row.put("session", sessionResult.get("session"));
            row.put("newCount", sessionResult.get("newCount"));
            row.put("interactionCount", sessionResult.get("interactionCount"));
            row.put("interactions", sessionResult.get("interactions"));
            sessions.add(row);
            totalNewCount += intValue(sessionResult.get("newCount"));
            totalInteractionCount += intValue(sessionResult.get("interactionCount"));
        }

        Map<String, Object> result = new LinkedHashMap<>();
        result.put("oobScanId", run.oobScanId());
        result.put("requestId", run.requestId());
        result.put("seedUrl", run.seedUrl());
        result.put("createdAt", run.createdAt());
        result.put("injectionMode", run.injectionMode());
        result.put("dispatchCount", run.dispatches().size());
        result.put("newCount", totalNewCount);
        result.put("interactionCount", totalInteractionCount);
        result.put("sessions", sessions);
        return result;
    }

    private List<Map<String, Object>> entityMap(Map<String, EndpointAggregate> endpointMap, Map<String, Object> arguments)
    {
        String nameLike = normalizeFilter(stringArg(arguments, "nameLike"));
        String valueLike = normalizeFilter(stringArg(arguments, "valueLike"));
        String locationFilter = normalizeFilter(stringArg(arguments, "location"));

        Map<String, GlobalEntityAccumulator> global = new LinkedHashMap<>();
        for (EndpointAggregate aggregate : endpointMap.values())
        {
            for (EntitySightingAccumulator sighting : collectEntitySightingAccumulators(aggregate))
            {
                if (nameLike != null && !sighting.name().toLowerCase(Locale.ROOT).contains(nameLike))
                {
                    continue;
                }
                if (valueLike != null && !sighting.value().toLowerCase(Locale.ROOT).contains(valueLike))
                {
                    continue;
                }
                if (locationFilter != null && sighting.locations().stream().noneMatch(item -> item.toLowerCase(Locale.ROOT).contains(locationFilter)))
                {
                    continue;
                }

                String key = sighting.name() + "|" + sighting.value();
                GlobalEntityAccumulator accumulator = global.computeIfAbsent(
                    key,
                    ignored -> new GlobalEntityAccumulator(sighting.name(), sighting.value(), sighting.valueType())
                );
                accumulator.add(aggregate, sighting);
            }
        }

        List<Map<String, Object>> payload = new ArrayList<>();
        global.values().stream()
            .sorted(Comparator
                .comparingInt(GlobalEntityAccumulator::endpointCount).reversed()
                .thenComparing(GlobalEntityAccumulator::historyCount, Comparator.reverseOrder())
                .thenComparing(GlobalEntityAccumulator::name))
            .forEach(item -> payload.add(item.toMap()));
        return payload;
    }

    private Map<String, Object> requestChain(List<HistoryEntry> history, Map<String, Object> arguments)
    {
        HistoryEntry seed = findHistory(history, String.valueOf(arguments.get("requestId")));
        int maxDepth = Math.max(1, Math.min(4, intArg(arguments, "maxDepth", 2)));
        int maxNodes = Math.max(1, Math.min(50, intArg(arguments, "maxNodes", 20)));

        Map<String, List<ObservedEntity>> observationsByHistoryId = new LinkedHashMap<>();
        for (HistoryEntry entry : history)
        {
            observationsByHistoryId.put(entry.getId(), extractObservedEntities(entry));
        }

        List<ObservedEntity> seedEntities = observationsByHistoryId.getOrDefault(seed.getId(), List.of());
        Set<String> visited = new LinkedHashSet<>();
        visited.add(seed.getId());

        Set<String> currentFrontierValues = new LinkedHashSet<>();
        for (ObservedEntity entity : seedEntities)
        {
            currentFrontierValues.add(entity.value());
        }

        List<Map<String, Object>> chainNodes = new ArrayList<>();
        for (int depth = 1; depth <= maxDepth && !currentFrontierValues.isEmpty() && chainNodes.size() < maxNodes; depth++)
        {
            Set<String> nextFrontierValues = new LinkedHashSet<>();
            for (HistoryEntry candidate : history)
            {
                if (visited.contains(candidate.getId()) || chainNodes.size() >= maxNodes)
                {
                    continue;
                }

                List<ObservedEntity> observed = observationsByHistoryId.getOrDefault(candidate.getId(), List.of());
                List<Map<String, Object>> shared = sharedEntities(currentFrontierValues, observed);
                if (shared.isEmpty())
                {
                    continue;
                }

                visited.add(candidate.getId());
                chainNodes.add(chainNode(seed, candidate, depth, shared));
                for (ObservedEntity entity : observed)
                {
                    nextFrontierValues.add(entity.value());
                }
            }
            currentFrontierValues = nextFrontierValues;
        }

        chainNodes.sort(Comparator.comparing(item -> String.valueOf(item.get("timestamp"))));
        List<String> replayOrder = new ArrayList<>();
        replayOrder.add(seed.getId());
        for (Map<String, Object> node : chainNodes)
        {
            replayOrder.add(String.valueOf(node.get("id")));
        }

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("seed", projectHistoryEntry(seed, false));
        payload.put("seedEntities", projectObservedEntities(seedEntities));
        payload.put("chain", chainNodes);
        payload.put("replayOrder", replayOrder);
        payload.put("depthUsed", maxDepth);
        payload.put("nodeCount", chainNodes.size());
        return payload;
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
        payload.put("relatedHistoryIds", projectRelatedHistoryIds(aggregate));
        payload.put("relatedHistoryRefs", projectRelatedHistoryRefs(aggregate));
        payload.put("concreteUrlExamples", projectConcreteUrlExamples(aggregate));
        payload.put("pathParameterExamples", projectPathParameterExamples(aggregate));
        payload.put("entitySightings", projectEntitySightings(aggregate));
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

    private List<String> projectRelatedHistoryIds(EndpointAggregate aggregate)
    {
        List<String> ids = new ArrayList<>();
        for (HistoryEntry entry : aggregate.getSampleRequests())
        {
            if (entry == null || entry.getId() == null || entry.getId().isBlank())
            {
                continue;
            }
            if (!ids.contains(entry.getId()))
            {
                ids.add(entry.getId());
            }
        }
        return ids;
    }

    private List<Map<String, Object>> projectRelatedHistoryRefs(EndpointAggregate aggregate)
    {
        List<Map<String, Object>> refs = new ArrayList<>();
        for (HistoryEntry entry : aggregate.getSampleRequests())
        {
            if (entry == null)
            {
                continue;
            }
            Map<String, Object> ref = new LinkedHashMap<>();
            ref.put("id", entry.getId());
            ref.put("timestamp", entry.getTimestamp());
            ref.put("method", entry.getMethod());
            ref.put("url", entry.getUrl());
            ref.put("host", entry.getHost());
            ref.put("statusCode", entry.getStatusCode());
            refs.add(ref);
        }
        return refs;
    }

    private List<String> projectConcreteUrlExamples(EndpointAggregate aggregate)
    {
        Set<String> urls = new LinkedHashSet<>();
        for (HistoryEntry entry : aggregate.getSampleRequests())
        {
            if (entry == null || entry.getUrl() == null || entry.getUrl().isBlank())
            {
                continue;
            }
            urls.add(entry.getUrl());
        }
        return new ArrayList<>(urls);
    }

    private Map<String, List<String>> projectPathParameterExamples(EndpointAggregate aggregate)
    {
        List<PathParameterBinding> bindings = pathParameterBindings(aggregate.getFingerprint().getNormalizedPath());
        Map<String, LinkedHashSet<String>> collected = new LinkedHashMap<>();
        for (PathParameterBinding binding : bindings)
        {
            collected.put(binding.name(), new LinkedHashSet<String>());
        }

        if (collected.isEmpty())
        {
            return Collections.emptyMap();
        }

        for (HistoryEntry entry : aggregate.getSampleRequests())
        {
            String concretePath = extractPathFromHistoryEntry(entry);
            if (concretePath == null || concretePath.isBlank())
            {
                continue;
            }
            String[] concreteSegments = splitPathSegments(concretePath);
            for (PathParameterBinding binding : bindings)
            {
                if (binding.segmentIndex() >= concreteSegments.length)
                {
                    continue;
                }

                LinkedHashSet<String> examples = collected.get(binding.name());
                if (examples != null && examples.size() < 5)
                {
                    examples.add(concreteSegments[binding.segmentIndex()]);
                }
            }
        }

        Map<String, List<String>> payload = new LinkedHashMap<>();
        collected.forEach((key, value) -> payload.put(key, new ArrayList<>(value)));
        return payload;
    }

    private List<Map<String, Object>> projectEntitySightings(EndpointAggregate aggregate)
    {
        List<Map<String, Object>> payload = new ArrayList<>();
        collectEntitySightingAccumulators(aggregate).stream()
            .sorted(Comparator.comparing(EntitySightingAccumulator::name).thenComparing(EntitySightingAccumulator::value))
            .forEach(item -> payload.add(item.toMap()));
        return payload;
    }

    private List<EntitySightingAccumulator> collectEntitySightingAccumulators(EndpointAggregate aggregate)
    {
        Map<String, EntitySightingAccumulator> sightings = new LinkedHashMap<>();
        List<PathParameterBinding> pathBindings = pathParameterBindings(aggregate.getFingerprint().getNormalizedPath());

        for (HistoryEntry entry : aggregate.getSampleRequests())
        {
            if (entry == null)
            {
                continue;
            }

            addPathSightings(sightings, pathBindings, entry);
            addRequestParameterSightings(sightings, entry);
        }
        return new ArrayList<>(sightings.values());
    }

    private String[] splitPathSegments(String path)
    {
        if (path == null || path.isBlank())
        {
            return new String[0];
        }
        return Arrays.stream(path.split("/"))
            .filter(segment -> segment != null && !segment.isBlank())
            .toArray(String[]::new);
    }

    private boolean isPlaceholderSegment(String segment)
    {
        return segment != null && segment.startsWith("{") && segment.endsWith("}");
    }

    private List<PathParameterBinding> pathParameterBindings(String normalizedPath)
    {
        String[] normalizedSegments = splitPathSegments(normalizedPath);
        List<PathParameterBinding> bindings = new ArrayList<>();
        Set<String> usedNames = new LinkedHashSet<>();
        int ordinal = 1;
        for (int index = 0; index < normalizedSegments.length; index++)
        {
            String normalizedSegment = normalizedSegments[index];
            if (!isPlaceholderSegment(normalizedSegment))
            {
                continue;
            }

            String placeholder = normalizedSegment.substring(1, normalizedSegment.length() - 1);
            String suggestedName = inferPathParameterName(normalizedSegments, index, placeholder, ordinal);
            String uniqueName = dedupeName(usedNames, suggestedName);
            usedNames.add(uniqueName);
            bindings.add(new PathParameterBinding(index, placeholder, uniqueName));
            ordinal++;
        }
        return bindings;
    }

    private String inferPathParameterName(String[] normalizedSegments, int placeholderIndex, String placeholder, int ordinal)
    {
        String anchor = nearestStaticSegment(normalizedSegments, placeholderIndex);
        String suffix = switch (placeholder.toLowerCase(Locale.ROOT))
        {
            case "token" -> "Token";
            case "ts" -> "Timestamp";
            default -> "Id";
        };

        if (anchor == null || anchor.isBlank())
        {
            return fallbackPathParameterName(placeholder, ordinal);
        }

        String base = toCamelCase(singularize(anchor));
        if (base.isBlank())
        {
            return fallbackPathParameterName(placeholder, ordinal);
        }
        return base + suffix;
    }

    private String nearestStaticSegment(String[] normalizedSegments, int placeholderIndex)
    {
        for (int index = placeholderIndex - 1; index >= 0; index--)
        {
            if (!isPlaceholderSegment(normalizedSegments[index]))
            {
                return normalizedSegments[index];
            }
        }
        for (int index = placeholderIndex + 1; index < normalizedSegments.length; index++)
        {
            if (!isPlaceholderSegment(normalizedSegments[index]))
            {
                return normalizedSegments[index];
            }
        }
        return null;
    }

    private String fallbackPathParameterName(String placeholder, int ordinal)
    {
        String base = switch (placeholder.toLowerCase(Locale.ROOT))
        {
            case "token" -> "token";
            case "ts" -> "timestamp";
            case "uuid" -> "uuid";
            case "objectid" -> "objectId";
            default -> "id";
        };
        return ordinal == 1 ? base : base + ordinal;
    }

    private String singularize(String value)
    {
        if (value == null || value.isBlank())
        {
            return "";
        }
        String normalized = value.trim();
        if (normalized.endsWith("ies") && normalized.length() > 3)
        {
            return normalized.substring(0, normalized.length() - 3) + "y";
        }
        if (normalized.endsWith("ses") && normalized.length() > 3)
        {
            return normalized.substring(0, normalized.length() - 2);
        }
        if (normalized.endsWith("s") && normalized.length() > 1)
        {
            return normalized.substring(0, normalized.length() - 1);
        }
        return normalized;
    }

    private String toCamelCase(String value)
    {
        if (value == null || value.isBlank())
        {
            return "";
        }

        String[] parts = value.split("[^A-Za-z0-9]+");
        StringBuilder builder = new StringBuilder();
        for (int index = 0; index < parts.length; index++)
        {
            String part = parts[index];
            if (part == null || part.isBlank())
            {
                continue;
            }
            String lower = part.toLowerCase(Locale.ROOT);
            if (builder.isEmpty())
            {
                builder.append(lower);
            }
            else
            {
                builder.append(Character.toUpperCase(lower.charAt(0)));
                if (lower.length() > 1)
                {
                    builder.append(lower.substring(1));
                }
            }
        }
        return builder.toString();
    }

    private String dedupeName(Set<String> usedNames, String suggestedName)
    {
        if (!usedNames.contains(suggestedName))
        {
            return suggestedName;
        }
        int suffix = 2;
        while (usedNames.contains(suggestedName + suffix))
        {
            suffix++;
        }
        return suggestedName + suffix;
    }

    private String extractPathFromHistoryEntry(HistoryEntry entry)
    {
        if (entry == null)
        {
            return null;
        }

        String requestRaw = entry.getRequestRaw();
        if (requestRaw != null && !requestRaw.isBlank())
        {
            String[] lines = requestRaw.split("\\r?\\n", 2);
            if (lines.length > 0)
            {
                String[] parts = lines[0].split(" ");
                if (parts.length >= 2)
                {
                    return stripQueryAndFragment(parts[1]);
                }
            }
        }

        String url = entry.getUrl();
        if (url == null || url.isBlank())
        {
            return null;
        }

        try
        {
            return stripQueryAndFragment(URI.create(url).getPath());
        }
        catch (RuntimeException ignored)
        {
            int schemeSeparator = url.indexOf("://");
            int start = schemeSeparator >= 0 ? url.indexOf('/', schemeSeparator + 3) : url.indexOf('/');
            if (start < 0)
            {
                return "/";
            }
            return stripQueryAndFragment(url.substring(start));
        }
    }

    private String stripQueryAndFragment(String value)
    {
        if (value == null || value.isBlank())
        {
            return "/";
        }

        int end = value.length();
        int queryIndex = value.indexOf('?');
        int fragmentIndex = value.indexOf('#');
        if (queryIndex >= 0)
        {
            end = Math.min(end, queryIndex);
        }
        if (fragmentIndex >= 0)
        {
            end = Math.min(end, fragmentIndex);
        }
        String path = value.substring(0, end);
        return path.isBlank() ? "/" : path;
    }

    private void addPathSightings(Map<String, EntitySightingAccumulator> sightings, List<PathParameterBinding> bindings, HistoryEntry entry)
    {
        if (bindings.isEmpty())
        {
            return;
        }

        String concretePath = extractPathFromHistoryEntry(entry);
        if (concretePath == null || concretePath.isBlank())
        {
            return;
        }

        String[] concreteSegments = splitPathSegments(concretePath);
        for (PathParameterBinding binding : bindings)
        {
            if (binding.segmentIndex() >= concreteSegments.length)
            {
                continue;
            }
            String value = concreteSegments[binding.segmentIndex()];
            if (!isMeaningfulSightingValue(value, false))
            {
                continue;
            }
            recordEntitySighting(
                sightings,
                binding.name(),
                value,
                "path",
                binding.placeholder(),
                entry
            );
        }
    }

    private void addRequestParameterSightings(Map<String, EntitySightingAccumulator> sightings, HistoryEntry entry)
    {
        HttpRequest request;
        try
        {
            request = requestFromEntry(entry);
        }
        catch (RuntimeException ignored)
        {
            return;
        }

        if (request == null)
        {
            return;
        }

        for (ParsedHttpParameter parameter : request.parameters())
        {
            String name = parameter.name();
            String value = parameter.value();
            boolean sensitive = isSensitiveName(name);
            if (!isMeaningfulSightingValue(value, sensitive))
            {
                continue;
            }

            String semanticName = parameterSemanticName(name);
            String location = parameter.type() == null ? "parameter" : parameter.type().toString().toLowerCase(Locale.ROOT);
            String valueType = inferSightingValueType(value);
            recordEntitySighting(sightings, semanticName, value, location, valueType, entry);
        }
    }

    private void recordEntitySighting(
        Map<String, EntitySightingAccumulator> sightings,
        String name,
        String value,
        String location,
        String valueType,
        HistoryEntry entry
    )
    {
        String key = name + "|" + value;
        EntitySightingAccumulator accumulator = sightings.computeIfAbsent(
            key,
            ignored -> new EntitySightingAccumulator(name, value, valueType)
        );
        accumulator.add(location, entry);
    }

    private boolean isMeaningfulSightingValue(String value, boolean sensitive)
    {
        if (value == null || value.isBlank())
        {
            return false;
        }
        if (sensitive)
        {
            return false;
        }
        if (value.length() > 128)
        {
            return false;
        }
        if (value.contains("\r") || value.contains("\n"))
        {
            return false;
        }
        return true;
    }

    private boolean isSensitiveName(String name)
    {
        if (name == null)
        {
            return false;
        }
        String lower = name.toLowerCase(Locale.ROOT);
        return lower.contains("token")
            || lower.contains("cookie")
            || lower.contains("session")
            || lower.contains("password")
            || lower.contains("secret")
            || lower.contains("authorization")
            || lower.contains("key");
    }

    private String parameterSemanticName(String rawName)
    {
        if (rawName == null || rawName.isBlank())
        {
            return "value";
        }
        String sanitized = sanitizeSemanticSource(rawName);
        if (sanitized.isBlank())
        {
            return "value";
        }
        String camel = toCamelCase(sanitized);
        if (camel.isBlank())
        {
            return "value";
        }
        return camel;
    }

    private String sanitizeSemanticSource(String rawName)
    {
        String trimmed = rawName == null ? "" : rawName.trim();
        if (trimmed.isBlank())
        {
            return "";
        }

        StringBuilder cleaned = new StringBuilder();
        int readableCount = 0;
        for (int index = 0; index < trimmed.length(); index++)
        {
            char current = trimmed.charAt(index);
            if (Character.isISOControl(current))
            {
                continue;
            }
            if (isReadableSemanticChar(current))
            {
                cleaned.append(current);
                readableCount++;
            }
            else
            {
                cleaned.append(' ');
            }
        }

        if (readableCount < Math.max(2, trimmed.length() / 3))
        {
            return "";
        }
        return cleaned.toString().trim();
    }

    private boolean isReadableSemanticChar(char value)
    {
        return Character.isLetterOrDigit(value)
            || value == '_'
            || value == '-'
            || value == '.'
            || value == '$'
            || value == '['
            || value == ']';
    }

    private String inferSightingValueType(String value)
    {
        if (value == null || value.isBlank())
        {
            return "string";
        }
        if (value.matches("^-?\\d+$"))
        {
            return "int";
        }
        if (value.matches("(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"))
        {
            return "uuid";
        }
        if (value.matches("^[0-9a-fA-F]{24}$"))
        {
            return "objectId";
        }
        return "string";
    }

    private List<ObservedEntity> extractObservedEntities(HistoryEntry entry)
    {
        if (entry == null)
        {
            return List.of();
        }

        Map<String, ObservedEntity> observed = new LinkedHashMap<>();
        addGenericPathObservedEntities(observed, entry);
        addGenericParameterObservedEntities(observed, entry);
        return new ArrayList<>(observed.values());
    }

    private void addGenericPathObservedEntities(Map<String, ObservedEntity> observed, HistoryEntry entry)
    {
        String path = extractPathFromHistoryEntry(entry);
        String[] segments = splitPathSegments(path);
        for (int index = 0; index < segments.length; index++)
        {
            String value = segments[index];
            String valueType = inferSightingValueType(value);
            if ("string".equals(valueType) && value.length() < 6)
            {
                continue;
            }
            if (!isMeaningfulSightingValue(value, false))
            {
                continue;
            }
            String name = inferPathParameterName(segments, index, valueType, index + 1);
            observed.putIfAbsent(name + "|" + value + "|path", new ObservedEntity(name, value, valueType, "path"));
        }
    }

    private void addGenericParameterObservedEntities(Map<String, ObservedEntity> observed, HistoryEntry entry)
    {
        HttpRequest request;
        try
        {
            request = requestFromEntry(entry);
        }
        catch (RuntimeException ignored)
        {
            return;
        }
        if (request == null)
        {
            return;
        }

        for (ParsedHttpParameter parameter : request.parameters())
        {
            String name = parameter.name();
            String value = parameter.value();
            boolean sensitive = isSensitiveName(name);
            if (!isMeaningfulSightingValue(value, sensitive))
            {
                continue;
            }
            String semanticName = parameterSemanticName(name);
            String location = parameter.type() == null ? "parameter" : parameter.type().toString().toLowerCase(Locale.ROOT);
            String valueType = inferSightingValueType(value);
            observed.putIfAbsent(
                semanticName + "|" + value + "|" + location,
                new ObservedEntity(semanticName, value, valueType, location)
            );
        }
    }

    private List<Map<String, Object>> sharedEntities(Set<String> frontierValues, List<ObservedEntity> observed)
    {
        List<Map<String, Object>> shared = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (ObservedEntity entity : observed)
        {
            if (!frontierValues.contains(entity.value()))
            {
                continue;
            }
            String dedupe = entity.name() + "|" + entity.value() + "|" + entity.location();
            if (!seen.add(dedupe))
            {
                continue;
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("name", entity.name());
            row.put("value", entity.value());
            row.put("valueType", entity.valueType());
            row.put("location", entity.location());
            shared.add(row);
        }
        return shared;
    }

    private List<Map<String, Object>> projectObservedEntities(List<ObservedEntity> observedEntities)
    {
        List<Map<String, Object>> payload = new ArrayList<>();
        for (ObservedEntity entity : observedEntities)
        {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("name", entity.name());
            row.put("value", entity.value());
            row.put("valueType", entity.valueType());
            row.put("location", entity.location());
            payload.add(row);
        }
        return payload;
    }

    private Map<String, Object> chainNode(HistoryEntry seed, HistoryEntry candidate, int depth, List<Map<String, Object>> shared)
    {
        Map<String, Object> node = projectHistoryEntry(candidate, false);
        node.put("depth", depth);
        node.put("sharedEntities", shared);
        node.put("sameHost", Objects.equals(seed.getHost(), candidate.getHost()));
        if (seed.getTimestamp() != null && candidate.getTimestamp() != null)
        {
            node.put("deltaMsFromSeed", candidate.getTimestamp().toEpochMilli() - seed.getTimestamp().toEpochMilli());
        }
        return node;
    }

    private String normalizeFilter(String value)
    {
        return value == null || value.isBlank() ? null : value.toLowerCase(Locale.ROOT);
    }

    private boolean matchesOobParameterSelection(ParsedHttpParameter parameter, List<String> requestedNames, List<String> requestedTypes)
    {
        if (parameter == null)
        {
            return false;
        }
        if (isSensitiveName(parameter.name()))
        {
            return false;
        }

        if (!requestedNames.isEmpty() && requestedNames.stream().noneMatch(item -> item.equalsIgnoreCase(parameter.name())))
        {
            return false;
        }

        String type = parameter.type() == null ? "" : parameter.type().toString();
        if (!requestedTypes.isEmpty() && requestedTypes.stream().noneMatch(item -> item.equalsIgnoreCase(type)))
        {
            return false;
        }

        if (requestedNames.isEmpty() && requestedTypes.isEmpty())
        {
            return switch (type.toUpperCase(Locale.ROOT))
            {
                case "URL", "BODY", "JSON", "XML", "XML_ATTRIBUTE", "MULTIPART_ATTRIBUTE" -> true;
                default -> false;
            };
        }
        return true;
    }

    private String mutateParameterValue(String originalValue, String payload, String injectionMode)
    {
        String base = originalValue == null ? "" : originalValue;
        if ("replace".equalsIgnoreCase(injectionMode))
        {
            return payload;
        }
        if (base.isBlank())
        {
            return payload;
        }
        return base + payload;
    }

    private String buildOobDispatchLabel(String baseLabel, ParsedHttpParameter parameter, int dispatchIndex)
    {
        String parameterName = parameter == null || parameter.name() == null || parameter.name().isBlank()
            ? "param" + dispatchIndex
            : parameter.name();
        return baseLabel + "-" + parameterName + "-" + dispatchIndex;
    }

    private String buildOobDispatchCustomData(String customData, HistoryEntry entry, ParsedHttpParameter parameter, String dispatchId)
    {
        String base = customData == null ? "" : customData.trim();
        StringBuilder value = new StringBuilder();
        if (!base.isBlank())
        {
            value.append(base).append("|");
        }
        value.append("dispatch=").append(dispatchId);
        value.append("|request=").append(entry.getId());
        value.append("|param=").append(parameter.name());
        value.append("|type=").append(parameter.type());
        return value.toString();
    }

    private List<Map<String, Object>> describeOobScanSessions(OobScanRun run)
    {
        List<Map<String, Object>> sessions = new ArrayList<>();
        for (OobDispatchRecord record : run.dispatches())
        {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("dispatchId", record.dispatchId());
            row.put("sessionId", record.sessionId());
            row.put("payload", record.payload());
            row.put("parameterName", record.parameterName());
            row.put("parameterType", record.parameterType());
            row.put("url", record.url());
            sessions.add(row);
        }
        return sessions;
    }

    private int intValue(Object value)
    {
        if (value instanceof Number number)
        {
            return number.intValue();
        }
        if (value == null)
        {
            return 0;
        }
        try
        {
            return Integer.parseInt(String.valueOf(value));
        }
        catch (NumberFormatException ignored)
        {
            return 0;
        }
    }

    private String truncateForReport(String value, int maxLength)
    {
        if (value == null || value.length() <= maxLength)
        {
            return value;
        }
        return value.substring(0, Math.max(0, maxLength - 3)) + "...";
    }

    @SuppressWarnings("unchecked")
    private List<String> stringListArg(Map<String, Object> arguments, String key)
    {
        Object value = arguments.get(key);
        if (!(value instanceof List<?> items))
        {
            return List.of();
        }
        List<String> result = new ArrayList<>();
        for (Object item : items)
        {
            if (item != null)
            {
                result.add(String.valueOf(item));
            }
        }
        return result;
    }

    private String defaultIfBlank(String value, String fallback)
    {
        return value == null || value.isBlank() ? fallback : value;
    }

    private record OobDispatchRecord(
        String dispatchId,
        String sessionId,
        String payload,
        String parameterName,
        String parameterType,
        String url
    )
    {
    }

    private record OobScanRun(
        String oobScanId,
        String requestId,
        String seedUrl,
        java.time.Instant createdAt,
        String injectionMode,
        List<OobDispatchRecord> dispatches
    )
    {
    }

    private record PathParameterBinding(int segmentIndex, String placeholder, String name)
    {
    }

    private record ObservedEntity(String name, String value, String valueType, String location)
    {
    }

    private static final class EntitySightingAccumulator
    {
        private final String name;
        private final String value;
        private final String valueType;
        private final Set<String> locations = new LinkedHashSet<>();
        private final Set<String> historyIds = new LinkedHashSet<>();
        private final Set<String> urls = new LinkedHashSet<>();

        private EntitySightingAccumulator(String name, String value, String valueType)
        {
            this.name = name;
            this.value = value;
            this.valueType = valueType;
        }

        private String name()
        {
            return name;
        }

        private String value()
        {
            return value;
        }

        private String valueType()
        {
            return valueType;
        }

        private Set<String> locations()
        {
            return locations;
        }

        private Set<String> historyIds()
        {
            return historyIds;
        }

        private Set<String> urls()
        {
            return urls;
        }

        private void add(String location, HistoryEntry entry)
        {
            if (location != null && !location.isBlank())
            {
                locations.add(location);
            }
            if (entry != null)
            {
                if (entry.getId() != null && !entry.getId().isBlank())
                {
                    historyIds.add(entry.getId());
                }
                if (entry.getUrl() != null && !entry.getUrl().isBlank() && urls.size() < 5)
                {
                    urls.add(entry.getUrl());
                }
            }
        }

        private Map<String, Object> toMap()
        {
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("name", name);
            payload.put("value", value);
            payload.put("valueType", valueType);
            payload.put("locations", new ArrayList<>(locations));
            payload.put("historyIds", new ArrayList<>(historyIds));
            payload.put("urls", new ArrayList<>(urls));
            payload.put("observedCount", historyIds.size());
            return payload;
        }
    }

    private static final class GlobalEntityAccumulator
    {
        private final String name;
        private final String value;
        private final String valueType;
        private final Set<String> locations = new LinkedHashSet<>();
        private final Set<String> historyIds = new LinkedHashSet<>();
        private final Set<String> urls = new LinkedHashSet<>();
        private final Set<String> fingerprintIds = new LinkedHashSet<>();
        private final Set<String> normalizedPaths = new LinkedHashSet<>();
        private final Set<String> methods = new LinkedHashSet<>();

        private GlobalEntityAccumulator(String name, String value, String valueType)
        {
            this.name = name;
            this.value = value;
            this.valueType = valueType;
        }

        private String name()
        {
            return name;
        }

        private int endpointCount()
        {
            return fingerprintIds.size();
        }

        private Integer historyCount()
        {
            return historyIds.size();
        }

        private void add(EndpointAggregate aggregate, EntitySightingAccumulator sighting)
        {
            locations.addAll(sighting.locations());
            historyIds.addAll(sighting.historyIds());
            urls.addAll(sighting.urls());
            fingerprintIds.add(aggregate.getFingerprint().toId());
            normalizedPaths.add(aggregate.getFingerprint().getNormalizedPath());
            methods.add(aggregate.getFingerprint().getMethod());
        }

        private Map<String, Object> toMap()
        {
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("name", name);
            payload.put("value", value);
            payload.put("valueType", valueType);
            payload.put("locations", new ArrayList<>(locations));
            payload.put("historyIds", new ArrayList<>(historyIds));
            payload.put("urls", new ArrayList<>(urls));
            payload.put("fingerprintIds", new ArrayList<>(fingerprintIds));
            payload.put("normalizedPaths", new ArrayList<>(normalizedPaths));
            payload.put("methods", new ArrayList<>(methods));
            payload.put("endpointCount", fingerprintIds.size());
            payload.put("historyCount", historyIds.size());
            return payload;
        }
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
        Map<String, Object> runtime = new LinkedHashMap<>();
        runtime.put("defaultAccessLevel", runtimeSettings.getDefaultAccessLevel().name());
        runtime.put("requireOperatorConfirm", runtimeSettings.isRequireOperatorConfirm());
        runtime.put("requireActiveConfirm", runtimeSettings.isRequireActiveConfirm());
        runtime.put("httpTimeoutMs", runtimeSettings.getHttpTimeoutMs());
        runtime.put("historyCacheTtlMs", runtimeSettings.getHistoryCacheTtlMs());
        runtime.put("historyMaxEntries", runtimeSettings.getHistoryMaxEntries());
        runtime.put("replayRetryCount", runtimeSettings.getReplayRetryCount());
        runtime.put("blockProductionScans", runtimeSettings.isBlockProductionScans());
        runtime.put("allowedHostsConfigured", !runtimeSettings.getAllowedHosts().trim().isEmpty());
        runtime.put("remoteClientAllowlistConfigured", !runtimeSettings.getRemoteClientAllowlist().trim().isEmpty());
        runtime.put("indexDbDirectoryOverride", runtimeSettings.getIndexDbDirectory());
        payload.put("initialized", initialized);
        payload.put("sessionActive", sessionId != null && !sessionId.isEmpty());
        payload.put("bind", currentBindHost + ":" + config.getBindPort());
        payload.put("lastMethod", lastMethod);
        payload.put("lastRequestEpochMs", lastRequestEpochMs);
        payload.put("lastError", lastError);
        payload.put("recentErrors", new ArrayList<Map<String, Object>>(recentErrors));
        payload.put("recentCalls", recentCallLogs());
        payload.put("runtime", runtime);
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
            tool("collaborator.generate_payload", "Create a Burp Collaborator session and generate an OOB payload", false, true, collaboratorGenerateSchema()),
            tool("collaborator.sessions", "List in-memory Burp Collaborator sessions created by this bridge", true, false, paginationOnlySchema()),
            tool("collaborator.poll", "Poll Burp Collaborator interactions for one session or one OOB scan run", true, false, collaboratorPollSchema()),
            tool("entity.map", "Build a cross-endpoint entity/value index from representative traffic", true, false, entityMapSchema()),
            tool("request.replay", "Replay a captured request through Burp HTTP stack", false, true, requestReplaySchema()),
            tool("request.send", "Send a raw or mutated request through Burp HTTP stack", false, true, requestSendSchema()),
            tool("request.mutate", "Mutate an existing request without sending it", false, false, requestMutateSchema()),
            tool("repeater.create_tab", "Open a request in Burp Repeater", false, true, repeaterCreateSchema()),
            tool("repeater.from_history", "Send a captured request to Burp Repeater", false, true, repeaterFromHistorySchema()),
            tool("scan.passive_analyze", "Run lightweight passive checks against one captured exchange", true, false, idSchema("requestId", "History request id")),
            tool("scan.active_start", "Start a Burp active audit for one request", false, true, scanActiveStartSchema()),
            tool("scan.oob_start", "Generate per-dispatch Collaborator payloads, inject them into parameters, and dispatch OOB probes", false, true, scanOobStartSchema()),
            tool("scan.batch_start", "Start a batch Burp active audit", false, true, scanBatchStartSchema()),
            tool("scan.status", "Get Burp scan status", true, false, idSchema("taskId", "Scan task id")),
            tool("scan.oob_status", "Poll Burp Collaborator interactions for an OOB scan session or individual session", true, false, collaboratorPollSchema()),
            tool("scan.stop", "Stop a Burp scan", false, true, scanStopSchema()),
            tool("export.openapi_candidate", "Generate an OpenAPI candidate from aggregated endpoints", true, false, emptySchema()),
            tool("export.collection", "Generate a Postman-like collection from aggregated endpoints", true, false, emptySchema()),
            tool("report.summary", "Generate a high-level traffic and endpoint summary", true, false, emptySchema()),
            tool("workflow.capture_login_context", "Capture likely login/session-bearing requests", false, false, workflowCaptureSchema()),
            tool("workflow.request_chain", "Infer a lightweight request chain around one captured request", true, false, requestChainSchema()),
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

    private Map<String, Object> entityMapSchema()
    {
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("nameLike", stringSchema("Optional semantic name substring filter, e.g. userId or gid"));
        properties.put("valueLike", stringSchema("Optional entity value substring filter"));
        properties.put("location", stringSchema("Optional location filter, e.g. path, url, body, cookie"));
        properties.put("offset", integerSchema("Pagination offset, default 0"));
        properties.put("limit", integerSchema("Pagination limit, default 100, max 1000"));
        properties.put("accessLevel", accessLevelSchema());
        return objectSchema(properties, Collections.emptyList());
    }

    private Map<String, Object> collaboratorGenerateSchema()
    {
        return objectSchema(
            Map.of(
                "label", stringSchema("Optional human-readable label for the Collaborator session"),
                "customData", stringSchema("Optional custom data to embed into the payload"),
                "withoutServerLocation", booleanSchema("Generate payload without explicit server location metadata"),
                "accessLevel", accessLevelSchema(),
                "confirm", booleanSchema("Set true unless Burp panel disables confirm")
            ),
            Collections.emptyList()
        );
    }

    private Map<String, Object> collaboratorPollSchema()
    {
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("sessionId", stringSchema("Collaborator session id previously returned by collaborator.generate_payload"));
        properties.put("oobScanId", stringSchema("Optional OOB scan id previously returned by scan.oob_start"));
        properties.put("payload", stringSchema("Optional specific Collaborator payload string to filter interactions"));
        properties.put("accessLevel", accessLevelSchema());
        return objectSchema(properties, Collections.emptyList());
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
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("rawRequest", stringSchema("Full raw HTTP request"));
        properties.put("requestId", stringSchema("Optional history request id; when present, request.send will reuse that request as the base"));
        properties.put("targetUrl", stringSchema("Optional absolute target URL used to derive HttpService for raw requests"));
        properties.put("secure", booleanSchema("Optional override for whether the raw request target should use TLS"));
        properties.put("mutations", mutationsArraySchema());
        properties.put("accessLevel", accessLevelSchema());
        properties.put("confirm", booleanSchema("Set true unless Burp panel disables confirm"));
        return objectSchema(properties, Collections.emptyList());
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

    private Map<String, Object> scanOobStartSchema()
    {
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("requestId", stringSchema("History request id"));
        properties.put("label", stringSchema("Optional Collaborator session label"));
        properties.put("customData", stringSchema("Optional custom data to embed into Collaborator payloads"));
        properties.put("withoutServerLocation", booleanSchema("Generate payload without explicit server location metadata"));
        properties.put("injectionMode", Map.of(
            "type", "string",
            "description", "How to inject the Collaborator payload into matched parameters",
            "enum", List.of("append", "replace")
        ));
        properties.put("parameterNames", Map.of(
            "type", "array",
            "description", "Optional parameter name allowlist",
            "items", Map.of("type", "string")
        ));
        properties.put("parameterTypes", Map.of(
            "type", "array",
            "description", "Optional parameter type allowlist, e.g. URL, BODY, JSON, COOKIE",
            "items", Map.of("type", "string")
        ));
        properties.put("accessLevel", accessLevelSchema());
        properties.put("confirm", booleanSchema("Set true unless Burp panel disables confirm"));
        return objectSchema(properties, List.of("requestId"));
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

    private Map<String, Object> requestChainSchema()
    {
        return objectSchema(
            Map.of(
                "requestId", stringSchema("Seed history request id"),
                "maxDepth", integerSchema("Maximum expansion depth, default 2"),
                "maxNodes", integerSchema("Maximum number of related requests, default 20"),
                "accessLevel", accessLevelSchema()
            ),
            List.of("requestId")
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
                appendRequestLog("staleSessionId", requestSessionId);
                return;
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
        if (allowsNonLoopbackClients())
        {
            return;
        }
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

    private boolean isAllowedClient(HttpExchange exchange)
    {
        if (exchange.getRemoteAddress() == null || exchange.getRemoteAddress().getAddress() == null)
        {
            return false;
        }
        InetAddress address = exchange.getRemoteAddress().getAddress();
        if (address.isLoopbackAddress())
        {
            return true;
        }
        if (!allowsNonLoopbackClients())
        {
            return false;
        }
        return isAllowlistedRemoteClient(address);
    }

    private boolean allowsNonLoopbackClients()
    {
        return PluginConfig.ALL_INTERFACES_BIND_HOST.equals(currentBindHost);
    }

    private boolean isAllowlistedRemoteClient(InetAddress address)
    {
        String raw = runtimeSettings.getRemoteClientAllowlist();
        if (raw == null || raw.trim().isEmpty())
        {
            return false;
        }
        String hostAddress = address.getHostAddress();
        for (String token : raw.split("[,\\r\\n]+"))
        {
            String rule = token.trim();
            if (rule.isEmpty())
            {
                continue;
            }
            if (matchesClientRule(address, hostAddress, rule))
            {
                return true;
            }
        }
        appendRequestLog("rejectedClientIp", hostAddress);
        return false;
    }

    private boolean matchesClientRule(InetAddress address, String hostAddress, String rule)
    {
        if (rule.contains("/"))
        {
            return matchesCidr(address, rule);
        }
        if ("localhost".equalsIgnoreCase(rule))
        {
            return address.isLoopbackAddress();
        }
        return hostAddress.equalsIgnoreCase(rule);
    }

    private boolean matchesCidr(InetAddress address, String cidr)
    {
        try
        {
            String[] parts = cidr.split("/", 2);
            if (parts.length != 2)
            {
                return false;
            }
            InetAddress networkAddress = InetAddress.getByName(parts[0].trim());
            int prefixLength = Integer.parseInt(parts[1].trim());
            byte[] addressBytes = address.getAddress();
            byte[] networkBytes = networkAddress.getAddress();
            if (addressBytes.length != networkBytes.length)
            {
                return false;
            }
            int maxPrefix = addressBytes.length * 8;
            if (prefixLength < 0 || prefixLength > maxPrefix)
            {
                return false;
            }
            BigInteger mask = prefixLength == 0
                ? BigInteger.ZERO
                : BigInteger.ONE.shiftLeft(prefixLength).subtract(BigInteger.ONE).shiftLeft(maxPrefix - prefixLength);
            BigInteger addressValue = new BigInteger(1, addressBytes);
            BigInteger networkValue = new BigInteger(1, networkBytes);
            return addressValue.and(mask).equals(networkValue.and(mask));
        }
        catch (Exception ignored)
        {
            return false;
        }
    }

    private String clientRejectionMessage(HttpExchange exchange)
    {
        String clientIp = exchange.getRemoteAddress() == null || exchange.getRemoteAddress().getAddress() == null
            ? "unknown"
            : exchange.getRemoteAddress().getAddress().getHostAddress();
        if (allowsNonLoopbackClients())
        {
            if (runtimeSettings.getRemoteClientAllowlist().trim().isEmpty())
            {
                return "MCP bridge rejected client " + clientIp
                    + " because bind host is 0.0.0.0 but Remote client allowlist is empty";
            }
            return "MCP bridge rejected client " + clientIp
                + " because it is not present in Remote client allowlist";
        }
        return "MCP bridge rejected non-loopback client " + clientIp + " while bound to 127.0.0.1";
    }

    private void startHttpServer(String bindHost)
    {
        try
        {
            server = HttpServer.create(new InetSocketAddress(bindHost, config.getBindPort()), 0);
            server.createContext("/health", new JsonHandler(exchange -> bridgeHealth()));
            server.createContext("/mcp", new JsonHandler(this::handleMcp));
            server.setExecutor(Executors.newCachedThreadPool());
            server.start();
            currentBindHost = bindHost;
        }
        catch (IOException e)
        {
            throw new IllegalStateException("Unable to start MCP bridge on " + bindHost + ":" + config.getBindPort(), e);
        }
    }

    private void stopHttpServer()
    {
        if (server != null)
        {
            server.stop(0);
            server = null;
        }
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
