package com.gq.burp.mcp.burp;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpMode;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.scanner.AuditConfiguration;
import burp.api.montoya.scanner.BuiltInAuditConfiguration;
import burp.api.montoya.scanner.audit.Audit;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import com.gq.burp.mcp.config.RuntimeSettings;
import com.gq.burp.mcp.model.HistoryEntry;
import com.gq.burp.mcp.security.AuditLogger;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class BurpFacade
{
    private static final Pattern HOST_HEADER_PATTERN = Pattern.compile("(?im)^Host:\\s*(.+?)\\s*$");
    private final MontoyaApi api;
    private final AuditLogger auditLogger;
    private final RuntimeSettings runtimeSettings;
    private final ScanTaskRegistry scanTaskRegistry = new ScanTaskRegistry();
    private volatile List<HistoryEntry> cachedHistory = List.of();
    private volatile long lastHistoryRefreshEpochMs;
    private volatile String lastHistoryError = "";

    public BurpFacade(MontoyaApi api, AuditLogger auditLogger, RuntimeSettings runtimeSettings)
    {
        this.api = api;
        this.auditLogger = auditLogger;
        this.runtimeSettings = runtimeSettings;
    }

    public synchronized List<HistoryEntry> proxyHistory()
    {
        long now = System.currentTimeMillis();
        if (!cachedHistory.isEmpty() && now - lastHistoryRefreshEpochMs <= runtimeSettings.getHistoryCacheTtlMs())
        {
            return cachedHistory;
        }

        try
        {
            List<ProxyHttpRequestResponse> items = new ArrayList<>();
            for (ProxyHttpRequestResponse item : api.proxy().history())
            {
                items.add(item);
            }

            int start = Math.max(0, items.size() - runtimeSettings.getHistoryMaxEntries());
            List<HistoryEntry> entries = new ArrayList<>();
            for (int itemIndex = start; itemIndex < items.size(); itemIndex++)
            {
                ProxyHttpRequestResponse item = items.get(itemIndex);
                HttpRequest request = item.request();
                String response = item.hasResponse() && item.response() != null ? item.response().toString() : "";
                String host = request.httpService().host();
                int status = item.hasResponse() && item.response() != null ? item.response().statusCode() : 0;
                String mimeType = item.hasResponse() && item.response() != null ? String.valueOf(item.response().mimeType()) : "unknown";
                entries.add(new HistoryEntry(
                    "history-" + (itemIndex - start),
                    Instant.now(),
                    host,
                    request.method(),
                    request.url(),
                    status,
                    request.toString(),
                    response,
                    mimeType,
                    "proxy"
                ));
            }

            cachedHistory = Collections.unmodifiableList(entries);
            lastHistoryRefreshEpochMs = now;
            lastHistoryError = "";
            return cachedHistory;
        }
        catch (RuntimeException e)
        {
            lastHistoryError = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            if (!cachedHistory.isEmpty())
            {
                auditLogger.log("history.cache_fallback", "reuse-last-good-history", lastHistoryError, true);
                return cachedHistory;
            }
            throw e;
        }
    }

    public HttpRequestResponse replay(HttpRequest request)
    {
        request = ensureBoundService(request);
        RuntimeException lastFailure = null;
        int maxAttempts = Math.max(1, runtimeSettings.getReplayRetryCount() + 1);
        for (int attempt = 1; attempt <= maxAttempts; attempt++)
        {
            try
            {
                return api.http().sendRequest(
                    request,
                    RequestOptions.requestOptions()
                        .withHttpMode(HttpMode.HTTP_1)
                        .withResponseTimeout(runtimeSettings.getHttpTimeoutMs())
                );
            }
            catch (RuntimeException e)
            {
                lastFailure = e;
                lastHistoryError = "replay attempt " + attempt + " failed: " + (e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage());
                if (attempt >= maxAttempts)
                {
                    break;
                }
                try
                {
                    Thread.sleep(Math.min(200L * attempt, 1000L));
                }
                catch (InterruptedException interruptedException)
                {
                    Thread.currentThread().interrupt();
                    throw new IllegalStateException("Interrupted while retrying Burp request replay", interruptedException);
                }
            }
        }
        throw lastFailure == null ? new IllegalStateException("Burp replay failed without an exception") : lastFailure;
    }

    public void sendToRepeater(HttpRequest request, String tabName)
    {
        request = ensureBoundService(request);
        if (tabName == null || tabName.isEmpty())
        {
            api.repeater().sendToRepeater(request);
        }
        else
        {
            api.repeater().sendToRepeater(request, tabName);
        }
    }

    public String startAudit(HttpRequest request)
    {
        Audit audit = api.scanner().startAudit(AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS));
        audit.addRequest(request);
        String taskId = "audit-" + System.nanoTime();
        scanTaskRegistry.put(taskId, audit);
        auditLogger.log("scan.active_start", "start-audit", request.url(), true);
        return taskId;
    }

    public String startBatchAudit(List<HttpRequest> requests)
    {
        Audit audit = api.scanner().startAudit(AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_ACTIVE_AUDIT_CHECKS));
        for (HttpRequest request : requests)
        {
            if (request.isInScope())
            {
                audit.addRequest(request);
            }
        }
        String taskId = "audit-batch-" + System.nanoTime();
        scanTaskRegistry.put(taskId, audit);
        auditLogger.log("scan.batch_start", "start-batch-audit", "batch:" + requests.size(), true);
        return taskId;
    }

    public Map<String, Object> taskStatus(String taskId)
    {
        Audit audit = scanTaskRegistry.get(taskId);
        if (audit == null)
        {
            throw new IllegalArgumentException("Unknown scan task: " + taskId);
        }
        return Map.of(
            "taskId", taskId,
            "statusMessage", audit.statusMessage(),
            "requestCount", audit.requestCount(),
            "errorCount", audit.errorCount(),
            "issueCount", audit.issues().size()
        );
    }

    public void stopTask(String taskId)
    {
        Audit audit = scanTaskRegistry.remove(taskId);
        if (audit != null)
        {
            audit.delete();
        }
    }

    public List<Map<String, Object>> issues()
    {
        List<Map<String, Object>> results = new ArrayList<>();
        for (AuditIssue issue : api.siteMap().issues())
        {
            results.add(Map.of(
                "name", issue.name(),
                "severity", issue.severity().toString(),
                "confidence", issue.confidence().toString(),
                "url", issue.baseUrl()
            ));
        }
        return results;
    }

    public List<String> inScopeHosts()
    {
        List<String> hosts = new ArrayList<>();
        for (HistoryEntry entry : proxyHistory())
        {
            if (api.scope().isInScope(entry.getUrl()) && hosts.stream().noneMatch(h -> h.equalsIgnoreCase(entry.getHost())))
            {
                hosts.add(entry.getHost().toLowerCase(Locale.ROOT));
            }
        }
        return hosts;
    }

    public Map<String, Object> status()
    {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("historyCacheSize", cachedHistory.size());
        payload.put("historyCacheTtlMs", runtimeSettings.getHistoryCacheTtlMs());
        payload.put("historyMaxEntries", runtimeSettings.getHistoryMaxEntries());
        payload.put("httpTimeoutMs", runtimeSettings.getHttpTimeoutMs());
        payload.put("replayRetryCount", runtimeSettings.getReplayRetryCount());
        payload.put("lastHistoryRefreshEpochMs", lastHistoryRefreshEpochMs);
        payload.put("lastHistoryError", lastHistoryError);
        payload.put("activeScanTasks", scanTaskRegistry.size());
        return payload;
    }

    private HttpRequest ensureBoundService(HttpRequest request)
    {
        if (request == null || request.httpService() != null)
        {
            return request;
        }

        HttpService inferred = inferService(request.toString());
        if (inferred == null)
        {
            return request;
        }

        try
        {
            HttpRequest rebound = request.withService(inferred);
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

    private HttpService inferService(String rawRequest)
    {
        if (rawRequest == null || rawRequest.isBlank())
        {
            return null;
        }

        Matcher matcher = HOST_HEADER_PATTERN.matcher(rawRequest);
        if (!matcher.find())
        {
            return null;
        }

        String hostHeader = matcher.group(1).trim();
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

        boolean secure = isLikelySecurePort(port);
        if (port == -1)
        {
            port = secure ? 443 : 80;
        }
        return HttpService.httpService(host, port, secure);
    }

    private int parsePort(String value, int fallback)
    {
        try
        {
            return Integer.parseInt(value);
        }
        catch (NumberFormatException ignored)
        {
            return fallback;
        }
    }

    private boolean isLikelySecurePort(int port)
    {
        return port == 443 || port == 8443 || port == 9443 || port == 4430;
    }
}
