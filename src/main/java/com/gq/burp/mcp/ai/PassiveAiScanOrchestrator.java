package com.gq.burp.mcp.ai;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.gq.burp.mcp.burp.BurpFacade;
import com.gq.burp.mcp.config.RuntimeSettings;
import com.gq.burp.mcp.core.RequestMutationEngine;
import com.gq.burp.mcp.core.TrafficIntelligenceService;
import com.gq.burp.mcp.model.EndpointAggregate;
import com.gq.burp.mcp.model.HistoryEntry;
import com.gq.burp.mcp.security.AuditLogger;

import java.io.IOException;
import java.net.URI;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

public class PassiveAiScanOrchestrator
{
    private final RuntimeSettings runtimeSettings;
    private final BurpFacade burpFacade;
    private final TrafficIntelligenceService trafficIntelligenceService;
    private final AuditLogger auditLogger;
    private final PromptPolicyEngine promptPolicyEngine = new PromptPolicyEngine();
    private final AiModelClient modelClient = new AiModelClient();
    private final RequestMutationEngine mutationEngine = new RequestMutationEngine();
    private final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor();
    private final ExecutorService workerPool = Executors.newCachedThreadPool();
    private final Deque<String> queue = new ArrayDeque<>();
    private final Map<String, PassiveAiScanTask> tasks = new ConcurrentHashMap<>();
    private final Map<String, EndpointRunState> endpointState = new ConcurrentHashMap<>();
    private final Map<String, Integer> runningHosts = new ConcurrentHashMap<>();
    private final Set<String> runningTaskIds = ConcurrentHashMap.newKeySet();
    private final List<Map<String, Object>> recentErrors = Collections.synchronizedList(new ArrayList<>());
    private volatile long sessionInputTokens;
    private volatile long sessionOutputTokens;
    private volatile long sessionTotalTokens;
    private volatile long sessionCachedInputTokens;
    private volatile boolean started;

    public PassiveAiScanOrchestrator(
        RuntimeSettings runtimeSettings,
        BurpFacade burpFacade,
        TrafficIntelligenceService trafficIntelligenceService,
        AuditLogger auditLogger
    )
    {
        this.runtimeSettings = runtimeSettings;
        this.burpFacade = burpFacade;
        this.trafficIntelligenceService = trafficIntelligenceService;
        this.auditLogger = auditLogger;
    }

    public synchronized void start()
    {
        if (started)
        {
            return;
        }
        started = true;
        scheduler.scheduleWithFixedDelay(this::safeSweep, 2000L, 3000L, TimeUnit.MILLISECONDS);
        scheduler.scheduleWithFixedDelay(this::safeDispatch, 2500L, 1000L, TimeUnit.MILLISECONDS);
        scheduler.scheduleWithFixedDelay(this::safeVerifyOob, 4000L, 4000L, TimeUnit.MILLISECONDS);
    }

    public synchronized void stop()
    {
        started = false;
        scheduler.shutdownNow();
        workerPool.shutdownNow();
    }

    public Map<String, Object> statusSnapshot()
    {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("enabled", runtimeSettings.isPassiveAiScanningEnabled());
        payload.put("provider", runtimeSettings.getAiProviderType().name());
        payload.put("model", runtimeSettings.getAiModel());
        payload.put("policy", runtimeSettings.getPassiveAiAutomationPolicy().name());
        payload.put("queueSize", queueSize());
        payload.put("running", runningTaskIds.size());
        payload.put("taskCount", tasks.size());
        payload.put("pendingApprovals", pendingApprovalsSnapshot().size());
        payload.put("sessionTokenUsage", Map.of(
            "inputTokens", sessionInputTokens,
            "outputTokens", sessionOutputTokens,
            "totalTokens", sessionTotalTokens,
            "cachedInputTokens", sessionCachedInputTokens
        ));
        payload.put("dailyTokenUsage", runtimeSettings.getAiDailyTokenUsage());
        payload.put("dailyProfileTokenUsage", runtimeSettings.getAiDailyProfileTokenUsage());
        payload.put("recentErrors", new ArrayList<>(recentErrors));
        return payload;
    }

    public List<Map<String, Object>> recentTasksSnapshot()
    {
        List<PassiveAiScanTask> copy = new ArrayList<>(tasks.values());
        copy.sort(Comparator.comparing(PassiveAiScanTask::getUpdatedAt).reversed());
        List<Map<String, Object>> payload = new ArrayList<>();
        boolean includeRaw = runtimeSettings.isPassiveAiKeepRawReasoning();
        for (PassiveAiScanTask task : copy.stream().limit(100).toList())
        {
            payload.add(task.toMap(includeRaw));
        }
        return payload;
    }

    public List<Map<String, Object>> pendingApprovalsSnapshot()
    {
        List<PassiveAiScanTask> payload = new ArrayList<>();
        for (PassiveAiScanTask task : tasks.values())
        {
            if (task.getStatus() == PassiveAiTaskStatus.NEEDS_APPROVAL)
            {
                payload.add(task);
            }
        }
        payload.sort(Comparator.comparing(PassiveAiScanTask::getUpdatedAt).reversed());
        return payload.stream().map(task -> task.toMap(runtimeSettings.isPassiveAiKeepRawReasoning())).toList();
    }

    public Map<String, Object> approveTask(String taskId)
    {
        PassiveAiScanTask task = tasks.get(taskId);
        if (task == null)
        {
            throw new IllegalArgumentException("Unknown passive AI task: " + taskId);
        }
        List<HistoryEntry> history = burpFacade.proxyHistory();
        Map<String, EndpointAggregate> endpointMap = trafficIntelligenceService.aggregate(history);
        EndpointAggregate aggregate = endpointMap.get(task.getFingerprintId());
        if (aggregate == null)
        {
            task.getExecutedActions().add(Map.of(
                "type", "approval_acknowledged",
                "result", "manual_review_required",
                "timestamp", Instant.now(),
                "note", "Endpoint is no longer present in current history snapshot"
            ));
        }
        else
        {
            for (Map<String, Object> action : task.getApprovalRequiredActions())
            {
                executeAction(task, aggregate, action);
            }
            maybeSyncIssue(task, aggregate);
        }
        task.setStatus(PassiveAiTaskStatus.COMPLETED);
        return task.toMap(runtimeSettings.isPassiveAiKeepRawReasoning());
    }

    public Map<String, Object> rejectTask(String taskId)
    {
        PassiveAiScanTask task = tasks.get(taskId);
        if (task == null)
        {
            throw new IllegalArgumentException("Unknown passive AI task: " + taskId);
        }
        task.setStatus(PassiveAiTaskStatus.SUPPRESSED);
        task.setSummary(defaultIfBlank(task.getSummary(), "Suppressed by operator"));
        return task.toMap(runtimeSettings.isPassiveAiKeepRawReasoning());
    }

    public Map<String, Object> forceSweep()
    {
        safeSweep();
        safeDispatch();
        return statusSnapshot();
    }

    private void safeSweep()
    {
        try
        {
            sweepHistory();
        }
        catch (Exception e)
        {
            noteError("sweep", e);
        }
    }

    private void safeDispatch()
    {
        try
        {
            dispatchQueued();
        }
        catch (Exception e)
        {
            noteError("dispatch", e);
        }
    }

    private void safeVerifyOob()
    {
        try
        {
            verifyPendingOobInteractions();
        }
        catch (Exception e)
        {
            noteError("oob-verify", e);
        }
    }

    private void sweepHistory()
    {
        if (!runtimeSettings.isPassiveAiScanningEnabled())
        {
            return;
        }
        if (runtimeSettings.getAiBaseUrl().isBlank() || runtimeSettings.getAiApiKey().isBlank() || runtimeSettings.getAiModel().isBlank())
        {
            return;
        }

        List<HistoryEntry> history = burpFacade.proxyHistory();
        Map<String, EndpointAggregate> endpointMap = trafficIntelligenceService.aggregate(history);
        for (Map.Entry<String, EndpointAggregate> entry : endpointMap.entrySet())
        {
            EndpointAggregate aggregate = entry.getValue();
            if (!shouldAnalyze(aggregate))
            {
                continue;
            }
            if (!passesScope(aggregate))
            {
                continue;
            }
            maybeEnqueue(entry.getKey(), aggregate);
        }
    }

    private boolean shouldAnalyze(EndpointAggregate aggregate)
    {
        if (aggregate.getSampleRequests().isEmpty())
        {
            return false;
        }
        if (!aggregate.getParams().isEmpty())
        {
            return true;
        }
        String path = safe(aggregate.getFingerprint().getNormalizedPath()).toLowerCase(Locale.ROOT);
        if (containsAny(path, "download", "file", "path", "object", "admin", "export"))
        {
            return true;
        }
        return aggregate.getStatusCodes().keySet().stream().anyMatch(code -> code >= 400);
    }

    private boolean passesScope(EndpointAggregate aggregate)
    {
        HistoryEntry sample = aggregate.getSampleRequests().get(0);
        return burpFacade.isInScope(sample.getUrl());
    }

    private void maybeEnqueue(String fingerprintId, EndpointAggregate aggregate)
    {
        EndpointRunState state = endpointState.computeIfAbsent(fingerprintId, ignored -> new EndpointRunState());
        long now = System.currentTimeMillis();
        String signature = promptPolicyEngine.fingerprintSignature(aggregate);
        if (signature.equals(state.lastSignature)
            && now - state.lastEnqueuedEpochMs < runtimeSettings.getPassiveAiDedupeWindowSec() * 1000L)
        {
            return;
        }
        if (state.analysisCount >= runtimeSettings.getPassiveAiMaxAnalysesPerEndpoint()
            && now - state.lastCompletedEpochMs < runtimeSettings.getPassiveAiRescanIntervalMin() * 60_000L)
        {
            return;
        }

        HistoryEntry sample = aggregate.getSampleRequests().get(0);
        PassiveAiScanTask task = new PassiveAiScanTask(
            "ai-scan-" + UUID.randomUUID(),
            fingerprintId,
            aggregate.getFingerprint().getNormalizedPath(),
            aggregate.getFingerprint().getMethod(),
            sample.getHost(),
            sample.getId()
        );
        task.setPromptTemplate(promptPolicyEngine.selectTemplate(aggregate));
        tasks.put(task.getTaskId(), task);
        synchronized (queue)
        {
            queue.addLast(task.getTaskId());
        }
        state.lastSignature = signature;
        state.lastEnqueuedEpochMs = now;
    }

    private void dispatchQueued()
    {
        if (!runtimeSettings.isPassiveAiScanningEnabled())
        {
            return;
        }
        while (runningTaskIds.size() < runtimeSettings.getPassiveAiMaxConcurrency())
        {
            String taskId;
            synchronized (queue)
            {
                taskId = queue.pollFirst();
            }
            if (taskId == null)
            {
                return;
            }
            PassiveAiScanTask task = tasks.get(taskId);
            if (task == null || task.getStatus() != PassiveAiTaskStatus.QUEUED)
            {
                continue;
            }
            if (runningHosts.getOrDefault(task.getHost(), 0) >= runtimeSettings.getPassiveAiPerHostConcurrency())
            {
                synchronized (queue)
                {
                    queue.addLast(taskId);
                }
                return;
            }

            runningTaskIds.add(taskId);
            runningHosts.merge(task.getHost(), 1, Integer::sum);
            workerPool.submit(() -> runTask(task));
        }
    }

    private void verifyPendingOobInteractions()
    {
        List<HistoryEntry> history = null;
        Map<String, EndpointAggregate> endpointMap = null;
        for (PassiveAiScanTask task : tasks.values())
        {
            boolean changed = false;
            for (Map<String, Object> action : task.getExecutedActions())
            {
                if (!"start_single_oob_probe".equals(stringValue(action.get("type"))))
                {
                    continue;
                }
                if (Boolean.TRUE.equals(action.get("verified")))
                {
                    continue;
                }
                Object sessionObject = action.get("session");
                if (!(sessionObject instanceof Map<?, ?> sessionMap))
                {
                    continue;
                }
                String sessionId = stringValue(sessionMap.get("sessionId"));
                if (sessionId.isBlank())
                {
                    continue;
                }
                Map<String, Object> poll = burpFacade.collaboratorPoll(sessionId, null);
                int interactionCount = integerValue(poll.get("interactionCount"), 0);
                if (interactionCount <= 0)
                {
                    continue;
                }
                action.put("verified", true);
                action.put("verificationReason", "collaborator interaction observed for session " + sessionId);
                action.put("collaboratorResult", poll);
                changed = true;
            }

            if (!changed)
            {
                continue;
            }

            finalizeVerification(task);
            if (history == null)
            {
                history = burpFacade.proxyHistory();
                endpointMap = trafficIntelligenceService.aggregate(history);
            }
            EndpointAggregate aggregate = endpointMap == null ? null : endpointMap.get(task.getFingerprintId());
            if (aggregate != null)
            {
                maybeSyncIssue(task, aggregate);
            }
            if (task.getStatus() == PassiveAiTaskStatus.COMPLETED && !task.isSyncedToIssues() && task.isVerificationConfirmed())
            {
                task.setStatus(PassiveAiTaskStatus.COMPLETED);
            }
        }
    }

    private void runTask(PassiveAiScanTask task)
    {
        try
        {
            task.setStatus(PassiveAiTaskStatus.RUNNING);
            analyzeAndExecute(task);
        }
        catch (Exception e)
        {
            task.setStatus(PassiveAiTaskStatus.ERROR);
            task.setErrorMessage(e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage());
            noteError("task:" + task.getTaskId(), e);
        }
        finally
        {
            runningTaskIds.remove(task.getTaskId());
            runningHosts.compute(task.getHost(), (ignored, count) ->
            {
                if (count == null || count <= 1)
                {
                    return null;
                }
                return count - 1;
            });
            EndpointRunState state = endpointState.computeIfAbsent(task.getFingerprintId(), ignored -> new EndpointRunState());
            state.analysisCount++;
            state.lastCompletedEpochMs = System.currentTimeMillis();
        }
    }

    private void analyzeAndExecute(PassiveAiScanTask task) throws IOException, InterruptedException
    {
        List<HistoryEntry> history = burpFacade.proxyHistory();
        Map<String, EndpointAggregate> endpointMap = trafficIntelligenceService.aggregate(history);
        EndpointAggregate aggregate = endpointMap.get(task.getFingerprintId());
        if (aggregate == null || aggregate.getSampleRequests().isEmpty())
        {
            task.setStatus(PassiveAiTaskStatus.SUPPRESSED);
            task.setSummary("Endpoint no longer available in current history snapshot");
            return;
        }

        Map<String, Object> supplementalContext = enrichTaskContext(task, aggregate, history);
        String prompt = promptPolicyEngine.buildPrompt(aggregate, supplementalContext);
        AiModelClient.ModelInvocationResult invocation = modelClient.analyze(runtimeSettings, prompt);
        task.setTokenUsage(
            invocation.usage().inputTokens(),
            invocation.usage().outputTokens(),
            invocation.usage().totalTokens(),
            invocation.usage().cachedInputTokens()
        );
        sessionInputTokens += invocation.usage().inputTokens();
        sessionOutputTokens += invocation.usage().outputTokens();
        sessionTotalTokens += invocation.usage().totalTokens();
        sessionCachedInputTokens += invocation.usage().cachedInputTokens();
        runtimeSettings.recordAiTokenUsage(
            runtimeSettings.getCurrentAiUsageProfileKey(),
            runtimeSettings.getCurrentAiUsageProfileLabel(),
            invocation.usage().inputTokens(),
            invocation.usage().outputTokens(),
            invocation.usage().totalTokens(),
            invocation.usage().cachedInputTokens()
        );
        if (runtimeSettings.isPassiveAiKeepRawReasoning())
        {
            task.setRawModelResponse(invocation.rawText());
        }

        Map<String, Object> structured = invocation.structured();
        applyStructuredResult(task, structured);
        executeAllowedActions(task, aggregate);
        finalizeVerification(task);
        maybeSyncIssue(task, aggregate);

        if (task.getStatus() == PassiveAiTaskStatus.RUNNING)
        {
            task.setStatus(task.getApprovalRequiredActions().isEmpty() ? PassiveAiTaskStatus.COMPLETED : PassiveAiTaskStatus.NEEDS_APPROVAL);
        }
    }

    @SuppressWarnings("unchecked")
    private void applyStructuredResult(PassiveAiScanTask task, Map<String, Object> structured)
    {
        task.setSummary(stringValue(structured.get("summary")));
        task.setEndpointRisk(stringValue(structured.get("endpointRisk")));
        task.setConfidence(stringValue(structured.get("confidence")));
        copyStringList(task.getRiskLabels(), structured.get("riskLabels"));
        copyObjectList(task.getInterestingParameters(), structured.get("interestingParameters"));
        copyObjectList(task.getAttackSurfaceHints(), structured.get("attackSurfaceHints"));
        copyObjectList(task.getProposedChecks(), structured.get("proposedChecks"));
        copyObjectList(task.getEvidenceHints(), structured.get("evidenceHints"));
        copyObjectList(task.getVerificationPlan(), structured.get("verificationPlan"));
        copyStringList(task.getReportableOnlyIf(), structured.get("reportableOnlyIf"));

        List<Map<String, Object>> proposed = normalizeActions(structured.get("proposedActions"));
        List<Map<String, Object>> autoActions = normalizeActions(structured.get("autoExecutableActions"));
        List<Map<String, Object>> approvalActions = normalizeActions(structured.get("approvalRequiredActions"));

        task.getProposedActions().clear();
        task.getProposedActions().addAll(proposed);
        task.getAutoExecutableActions().clear();
        task.getAutoExecutableActions().addAll(autoActions);
        task.getApprovalRequiredActions().clear();
        task.getApprovalRequiredActions().addAll(approvalActions);
        if (task.getRiskLabels().isEmpty() && !task.getEndpointRisk().isBlank())
        {
            task.getRiskLabels().add(task.getEndpointRisk());
        }
    }

    private void executeAllowedActions(PassiveAiScanTask task, EndpointAggregate aggregate)
    {
        PassiveAiAutomationPolicy policy = runtimeSettings.getPassiveAiAutomationPolicy();
        if (policy == PassiveAiAutomationPolicy.READ_ONLY_ANALYSIS)
        {
            task.setStatus(task.getApprovalRequiredActions().isEmpty() ? PassiveAiTaskStatus.COMPLETED : PassiveAiTaskStatus.NEEDS_APPROVAL);
            return;
        }

        for (Map<String, Object> action : task.getAutoExecutableActions())
        {
            executeAction(task, aggregate, action);
        }

        if (!task.getApprovalRequiredActions().isEmpty())
        {
            if (policy == PassiveAiAutomationPolicy.FULL_AUTO && !runtimeSettings.isPassiveAiRequireApproval())
            {
                for (Map<String, Object> action : task.getApprovalRequiredActions())
                {
                    executeAction(task, aggregate, action);
                }
                task.setStatus(PassiveAiTaskStatus.COMPLETED);
            }
            else
            {
                task.setStatus(PassiveAiTaskStatus.NEEDS_APPROVAL);
            }
        }
        else
        {
            task.setStatus(PassiveAiTaskStatus.COMPLETED);
        }
    }

    private void executeAction(PassiveAiScanTask task, EndpointAggregate aggregate, Map<String, Object> action)
    {
        String type = stringValue(action.get("type"));
        if (type.isBlank())
        {
            task.getExecutedActions().add(Map.of("result", "ignored", "reason", "missing action type"));
            return;
        }
        HistoryEntry entry = aggregate.getSampleRequests().isEmpty() ? null : aggregate.getSampleRequests().get(0);
        if (entry == null)
        {
            task.getExecutedActions().add(Map.of("type", type, "result", "ignored", "reason", "no representative request"));
            return;
        }

        try
        {
            Map<String, Object> result = switch (type)
            {
                case "replay_without_optional_header" -> replayWithoutOptionalHeader(entry);
                case "swap_id_with_known_example" -> swapIdWithKnownExample(aggregate, entry);
                case "toggle_http_method" -> toggleHttpMethod(entry);
                case "replace_download_like_param_with_safe_probe" -> replaceKeywordParameter(entry, "download");
                case "replace_path_like_param_with_traversal_probe" -> replaceKeywordParameter(entry, "path");
                case "start_single_oob_probe" -> startSingleOobProbe(entry);
                case "send_single_low_impact_injection_probe" -> startLowImpactProbe(entry);
                default -> Map.of("type", type, "result", "rejected", "reason", "unsupported action");
            };
            task.getExecutedActions().add(result);
        }
        catch (Exception e)
        {
            task.getExecutedActions().add(Map.of(
                "type", type,
                "result", "error",
                "reason", e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage()
            ));
        }
    }

    private Map<String, Object> replayWithoutOptionalHeader(HistoryEntry entry)
    {
        HttpRequest request = requestFromEntry(entry)
            .withRemovedHeader("Referer")
            .withRemovedHeader("Origin")
            .withRemovedHeader("Authorization")
            .withRemovedHeader("X-Api-Key")
            .withRemovedHeader("X-Auth-Token")
            .withRemovedHeader("Cookie");
        HttpRequestResponse response = burpFacade.replay(request);
        return actionResult("replay_without_optional_header", request, response, entry);
    }

    private Map<String, Object> swapIdWithKnownExample(EndpointAggregate aggregate, HistoryEntry entry)
    {
        HttpRequest request = requestFromEntry(entry);
        String replacement = findDifferentIdExample(aggregate, request);
        if (replacement == null)
        {
            return Map.of("type", "swap_id_with_known_example", "result", "skipped", "reason", "no alternate id example");
        }

        for (ParsedHttpParameter parameter : request.parameters())
        {
            String name = safe(parameter.name()).toLowerCase(Locale.ROOT);
            if (name.equals("id") || name.endsWith("id") || name.contains("uuid") || name.contains("gid"))
            {
                HttpParameter updated = HttpParameter.parameter(parameter.name(), replacement, parameter.type());
                request = request.withUpdatedParameters(updated);
                HttpRequestResponse response = burpFacade.replay(request);
                return actionResult("swap_id_with_known_example", request, response, entry);
            }
        }
        return Map.of("type", "swap_id_with_known_example", "result", "skipped", "reason", "no id-like parameter");
    }

    private Map<String, Object> toggleHttpMethod(HistoryEntry entry)
    {
        HttpRequest request = requestFromEntry(entry);
        String nextMethod = "GET".equalsIgnoreCase(request.method()) ? "POST" : "GET";
        request = request.withMethod(nextMethod);
        HttpRequestResponse response = burpFacade.replay(request);
        return actionResult("toggle_http_method", request, response, entry);
    }

    private Map<String, Object> replaceKeywordParameter(HistoryEntry entry, String keyword)
    {
        HttpRequest request = requestFromEntry(entry);
        for (ParsedHttpParameter parameter : request.parameters())
        {
            String name = safe(parameter.name()).toLowerCase(Locale.ROOT);
            if (!name.contains(keyword) && !name.contains("file") && !name.contains("path"))
            {
                continue;
            }
            String probe = "download".equals(keyword) ? "../../../../etc/passwd" : "..\\..\\..\\..\\windows\\win.ini";
            HttpParameter updated = HttpParameter.parameter(parameter.name(), probe, parameter.type());
            request = request.withUpdatedParameters(updated);
            HttpRequestResponse response = burpFacade.replay(request);
            return actionResult("replace_" + keyword + "_probe", request, response, entry);
        }
        return Map.of("type", "replace_" + keyword + "_probe", "result", "skipped", "reason", "no matching parameter");
    }

    private Map<String, Object> startSingleOobProbe(HistoryEntry entry)
    {
        HttpRequest request = requestFromEntry(entry);
        for (ParsedHttpParameter parameter : request.parameters())
        {
            String name = safe(parameter.name()).toLowerCase(Locale.ROOT);
            if (!(name.contains("url") || name.contains("callback") || name.contains("redirect")))
            {
                continue;
            }
            Map<String, Object> session = burpFacade.createCollaboratorSession("passive-ai-single-oob", "task=" + entry.getId(), false);
            HttpParameter updated = HttpParameter.parameter(parameter.name(), stringValue(session.get("payload")), parameter.type());
            request = request.withUpdatedParameters(updated);
            HttpRequestResponse response = burpFacade.replay(request);
            Map<String, Object> result = actionResult("start_single_oob_probe", request, response, entry);
            result.put("session", session);
            return result;
        }
        return Map.of("type", "start_single_oob_probe", "result", "skipped", "reason", "no OOB-suitable parameter");
    }

    private Map<String, Object> startLowImpactProbe(HistoryEntry entry)
    {
        HttpRequest request = requestFromEntry(entry);
        for (ParsedHttpParameter parameter : request.parameters())
        {
            if (parameter.type() == HttpParameterType.COOKIE || parameter.type() == HttpParameterType.XML_ATTRIBUTE)
            {
                continue;
            }
            String probe = parameter.value() == null || parameter.value().isBlank() ? "'" : parameter.value() + "'";
            HttpParameter updated = HttpParameter.parameter(parameter.name(), probe, parameter.type());
            request = request.withUpdatedParameters(updated);
            HttpRequestResponse response = burpFacade.replay(request);
            return actionResult("send_single_low_impact_injection_probe", request, response, entry);
        }
        return Map.of("type", "send_single_low_impact_injection_probe", "result", "skipped", "reason", "no injectable parameter");
    }

    private void maybeSyncIssue(PassiveAiScanTask task, EndpointAggregate aggregate)
    {
        if (!runtimeSettings.isPassiveAiSyncIssues() || task.isSyncedToIssues())
        {
            return;
        }
        if (runtimeSettings.isPassiveAiRigorousMode() && !task.isVerificationConfirmed())
        {
            return;
        }
        if (!shouldCreateIssue(task))
        {
            return;
        }
        HistoryEntry entry = aggregate.getSampleRequests().isEmpty() ? null : aggregate.getSampleRequests().get(0);
        if (entry == null)
        {
            return;
        }

        try
        {
            burpFacade.addAiIssue(
                "[Passive AI] " + defaultIfBlank(task.getSummary(), task.getNormalizedPath()),
                buildIssueDetail(task),
                "Review the captured request, validate authorization boundaries, and confirm the suggested exploit path with targeted follow-up testing.",
                entry.getUrl(),
                severityFor(task),
                confidenceFor(task),
                List.of()
            );
            task.setSyncedToIssues(true);
        }
        catch (RuntimeException e)
        {
            noteError("issue-sync:" + task.getTaskId(), e);
        }
    }

    private boolean shouldCreateIssue(PassiveAiScanTask task)
    {
        for (String rule : task.getReportableOnlyIf())
        {
            if (rule != null && !rule.isBlank())
            {
                break;
            }
        }
        String risk = safe(task.getEndpointRisk()).toLowerCase(Locale.ROOT);
        if (risk.contains("high") || risk.contains("critical"))
        {
            return true;
        }
        String summary = safe(task.getSummary()).toLowerCase(Locale.ROOT);
        if (containsAny(summary, "unauthor", "idor", "download", "travers", "inject", "ssrf", "oob", "sensitive"))
        {
            return true;
        }
        return task.getRiskLabels().stream().anyMatch(label ->
            containsAny(label.toLowerCase(Locale.ROOT), "authorization", "idor", "download", "ssrf", "cloud", "admin", "sqli"));
    }

    private Map<String, Object> enrichTaskContext(PassiveAiScanTask task, EndpointAggregate aggregate, List<HistoryEntry> history)
    {
        List<Map<String, Object>> historyRefs = projectRelatedHistoryRefs(aggregate);
        List<String> concreteUrls = projectConcreteUrlExamples(aggregate);
        List<Map<String, Object>> entitySightings = projectEntitySightings(aggregate);
        Map<String, Object> requestChain = buildRequestChain(history, task.getRequestId(), 2, 12);

        replaceList(task.getRelatedHistoryRefs(), historyRefs);
        replaceStringList(task.getConcreteUrlExamples(), concreteUrls);
        replaceList(task.getEntitySightings(), entitySightings);
        replaceList(task.getSeedEntities(), castMapList(requestChain.get("seedEntities")));
        replaceList(task.getRequestChain(), castMapList(requestChain.get("chain")));
        replaceStringList(task.getReplayOrder(), castStringList(requestChain.get("replayOrder")));

        Map<String, Object> supplemental = new LinkedHashMap<>();
        supplemental.put("relatedHistoryRefs", historyRefs);
        supplemental.put("concreteUrlExamples", concreteUrls);
        supplemental.put("entitySightings", entitySightings);
        supplemental.put("seedEntities", task.getSeedEntities());
        supplemental.put("requestChain", task.getRequestChain());
        supplemental.put("replayOrder", task.getReplayOrder());
        return supplemental;
    }

    private String buildIssueDetail(PassiveAiScanTask task)
    {
        return """
            Passive AI Scan Summary:
            %s

            Risk:
            %s

            Risk labels:
            %s

            Confidence:
            %s

            Verification:
            %s

            Report only if:
            %s

            Executed actions:
            %s

            Evidence hints:
            %s

            OOB verification note:
            %s
            """.formatted(
            defaultIfBlank(task.getSummary(), "No summary"),
            defaultIfBlank(task.getEndpointRisk(), "unknown"),
            task.getRiskLabels(),
            defaultIfBlank(task.getConfidence(), "unknown"),
            defaultIfBlank(task.getVerificationSummary(), runtimeSettings.isPassiveAiRigorousMode() ? "Not confirmed" : "Best-effort analysis mode"),
            task.getReportableOnlyIf(),
            task.getExecutedActions(),
            task.getEvidenceHints(),
            oobNote(task)
        );
    }

    private AuditIssueSeverity severityFor(PassiveAiScanTask task)
    {
        String risk = safe(task.getEndpointRisk()).toLowerCase(Locale.ROOT);
        if (risk.contains("critical") || risk.contains("high"))
        {
            return AuditIssueSeverity.HIGH;
        }
        if (risk.contains("medium"))
        {
            return AuditIssueSeverity.MEDIUM;
        }
        if (risk.contains("low"))
        {
            return AuditIssueSeverity.LOW;
        }
        return AuditIssueSeverity.INFORMATION;
    }

    private AuditIssueConfidence confidenceFor(PassiveAiScanTask task)
    {
        if (task.isVerificationConfirmed())
        {
            return AuditIssueConfidence.CERTAIN;
        }
        for (Map<String, Object> action : task.getExecutedActions())
        {
            String result = safe(stringValue(action.get("result"))).toLowerCase(Locale.ROOT);
            if ("executed".equals(result))
            {
                return AuditIssueConfidence.FIRM;
            }
        }
        return AuditIssueConfidence.TENTATIVE;
    }

    private String findDifferentIdExample(EndpointAggregate aggregate, HttpRequest request)
    {
        Set<String> currentValues = new LinkedHashSet<>();
        for (ParsedHttpParameter parameter : request.parameters())
        {
            String name = safe(parameter.name()).toLowerCase(Locale.ROOT);
            if (name.equals("id") || name.endsWith("id") || name.contains("uuid") || name.contains("gid"))
            {
                currentValues.add(safe(parameter.value()));
            }
        }
        for (var descriptor : aggregate.getParams().values())
        {
            String name = safe(descriptor.getName()).toLowerCase(Locale.ROOT);
            if (!(name.equals("id") || name.endsWith("id") || name.contains("uuid") || name.contains("gid")))
            {
                continue;
            }
            for (String example : descriptor.getExamples())
            {
                if (example != null && !currentValues.contains(example))
                {
                    return example;
                }
            }
        }
        return null;
    }

    private HttpRequest requestFromEntry(HistoryEntry entry)
    {
        HttpRequest request = HttpRequest.httpRequest(entry.getRequestRaw());
        return request.withService(serviceForUrl(entry.getUrl()));
    }

    private HttpService serviceForUrl(String url)
    {
        URI uri = URI.create(url);
        boolean secure = "https".equalsIgnoreCase(uri.getScheme());
        int port = uri.getPort() == -1 ? (secure ? 443 : 80) : uri.getPort();
        return HttpService.httpService(uri.getHost(), port, secure);
    }

    private Map<String, Object> actionResult(String type, HttpRequest request, HttpRequestResponse response, HistoryEntry baseline)
    {
        Map<String, Object> payload = new LinkedHashMap<>();
        String responseText = response != null && response.response() != null ? safe(response.response().toString()) : "";
        int statusCode = response != null && response.response() != null ? response.response().statusCode() : 0;
        int baselineStatus = baseline == null ? 0 : baseline.getStatusCode();
        String baselineResponse = baseline == null ? "" : safe(baseline.getResponseRaw());
        boolean verified = verificationSignal(type, request, statusCode, responseText, baselineStatus, baselineResponse);
        payload.put("type", type);
        payload.put("result", "executed");
        payload.put("url", request.url());
        payload.put("method", request.method());
        payload.put("statusCode", statusCode);
        payload.put("baselineStatusCode", baselineStatus);
        payload.put("responseBytes", responseText.length());
        payload.put("verified", verified);
        payload.put("verificationReason", verificationReason(type, request, statusCode, responseText, baselineStatus, baselineResponse));
        payload.put("timestamp", Instant.now());
        return payload;
    }

    private void finalizeVerification(PassiveAiScanTask task)
    {
        if (!runtimeSettings.isPassiveAiRigorousMode())
        {
            task.setVerificationConfirmed(false);
            task.setVerificationSummary("Rigorous mode disabled; findings are analysis-driven");
            return;
        }

        if (task.getRiskLabels().isEmpty())
        {
            task.setVerificationConfirmed(false);
            task.setVerificationSummary("No routed risk labels were available for verification");
            return;
        }

        List<String> confirmedDomains = new ArrayList<>();
        List<String> unmetDomains = new ArrayList<>();
        for (String label : task.getRiskLabels())
        {
            if (domainVerified(task, label))
            {
                confirmedDomains.add(label);
            }
            else
            {
                unmetDomains.add(label);
            }
        }

        task.setVerificationConfirmed(!confirmedDomains.isEmpty() && unmetDomains.isEmpty());
        if (task.isVerificationConfirmed())
        {
            task.setVerificationSummary("Verified domains: " + confirmedDomains);
            return;
        }
        if (!confirmedDomains.isEmpty())
        {
            task.setVerificationSummary("Partially verified domains " + confirmedDomains + ", unmet domains " + unmetDomains);
            return;
        }
        task.setVerificationSummary("No domain met the configured verification threshold. Unmet domains: " + unmetDomains);
    }

    private boolean domainVerified(PassiveAiScanTask task, String label)
    {
        return switch (label)
        {
            case "authorization-idor", "auth-session-role-tenant" -> hasVerifiedAction(task, "swap_id_with_known_example", "replay_without_optional_header");
            case "sqli-input-validation" -> hasVerifiedAction(task, "send_single_low_impact_injection_probe");
            case "download-path-traversal", "cloud-storage-metadata" -> hasVerifiedAction(task, "replace_download_probe", "replace_path_probe", "replace_download_like_param_with_safe_probe", "replace_path_like_param_with_traversal_probe");
            case "ssrf-oob" -> hasVerifiedAction(task, "start_single_oob_probe");
            case "container-internal-admin" -> hasVerifiedAction(task, "toggle_http_method", "replay_without_optional_header");
            default -> hasAnyVerifiedAction(task);
        };
    }

    private boolean hasAnyVerifiedAction(PassiveAiScanTask task)
    {
        for (Map<String, Object> action : task.getExecutedActions())
        {
            if (Boolean.TRUE.equals(action.get("verified")))
            {
                return true;
            }
        }
        return false;
    }

    private boolean hasVerifiedAction(PassiveAiScanTask task, String... actionTypes)
    {
        Set<String> accepted = Set.of(actionTypes);
        for (Map<String, Object> action : task.getExecutedActions())
        {
            if (accepted.contains(stringValue(action.get("type"))) && Boolean.TRUE.equals(action.get("verified")))
            {
                return true;
            }
        }
        return false;
    }

    private boolean verificationSignal(
        String type,
        HttpRequest request,
        int statusCode,
        String responseText,
        int baselineStatusCode,
        String baselineResponseText
    )
    {
        String lowerBody = responseText.toLowerCase(Locale.ROOT);
        String lowerBaseline = baselineResponseText.toLowerCase(Locale.ROOT);
        return switch (type)
        {
            case "replace_download_probe", "replace_path_probe", "replace_download_like_param_with_safe_probe", "replace_path_like_param_with_traversal_probe" ->
                containsAny(lowerBody, "root:x:", "[extensions]", "for 16-bit app support", "/etc/passwd", "daemon:", "bin/bash", "drivers", "[fonts]");
            case "swap_id_with_known_example" ->
                isSuccess(statusCode)
                    && isSuccess(baselineStatusCode)
                    && materiallyDifferent(lowerBody, lowerBaseline)
                    && !containsAny(lowerBody, "unauthorized", "forbidden", "access denied", "not found");
            case "replay_without_optional_header" ->
                isSuccess(statusCode)
                    && containsAuthHeader(request)
                    && !containsAny(lowerBody, "login", "signin", "unauthorized", "forbidden", "access denied");
            case "toggle_http_method" ->
                isSuccess(statusCode)
                    && containsAny(lowerBody, "actuator", "swagger", "openapi", "metrics", "prometheus", "health", "env");
            case "send_single_low_impact_injection_probe" ->
                containsAny(lowerBody, "sql", "syntax", "exception", "unexpected token", "unterminated", "traceback", "ora-", "mysql", "postgres", "sqlite")
                    || booleanDifference(lowerBody, lowerBaseline);
            case "start_single_oob_probe" ->
                false;
            default ->
                false;
        };
    }

    private String verificationReason(
        String type,
        HttpRequest request,
        int statusCode,
        String responseText,
        int baselineStatusCode,
        String baselineResponseText
    )
    {
        String lowerBody = responseText.toLowerCase(Locale.ROOT);
        String lowerBaseline = baselineResponseText.toLowerCase(Locale.ROOT);
        if (switch (type)
        {
            case "replace_download_probe", "replace_path_probe", "replace_download_like_param_with_safe_probe", "replace_path_like_param_with_traversal_probe" -> containsAny(lowerBody, "root:x:", "[extensions]", "/etc/passwd", "win.ini");
            default -> false;
        })
        {
            return "file disclosure indicator detected";
        }
        if ("send_single_low_impact_injection_probe".equals(type) && containsAny(lowerBody, "sql", "syntax", "ora-", "mysql", "sqlite", "postgres"))
        {
            return "database error indicator detected";
        }
        if ("send_single_low_impact_injection_probe".equals(type) && booleanDifference(lowerBody, lowerBaseline))
        {
            return "boolean-style behavioural difference observed";
        }
        if ("swap_id_with_known_example".equals(type)
            && isSuccess(statusCode)
            && isSuccess(baselineStatusCode)
            && materiallyDifferent(lowerBody, lowerBaseline))
        {
            return "alternate identifier returned a materially different successful response";
        }
        if ("replay_without_optional_header".equals(type)
            && containsAuthHeader(request)
            && isSuccess(statusCode)
            && !containsAny(lowerBody, "login", "signin", "unauthorized", "forbidden", "access denied"))
        {
            return "reduced-auth replay still returned a successful response";
        }
        if ("toggle_http_method".equals(type)
            && isSuccess(statusCode)
            && containsAny(lowerBody, "actuator", "swagger", "openapi", "metrics", "prometheus", "health", "env"))
        {
            return "internal admin or actuator-style content exposed successfully";
        }
        if ("start_single_oob_probe".equals(type))
        {
            return "probe dispatched; await collaborator interaction before reporting";
        }
        return "no strong verification signal";
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> normalizeActions(Object raw)
    {
        if (!(raw instanceof List<?> list))
        {
            return List.of();
        }
        List<Map<String, Object>> result = new ArrayList<>();
        for (Object item : list)
        {
            if (item instanceof Map<?, ?> map)
            {
                Map<String, Object> row = new LinkedHashMap<>();
                for (Map.Entry<?, ?> entry : map.entrySet())
                {
                    row.put(String.valueOf(entry.getKey()), entry.getValue());
                }
                result.add(row);
            }
        }
        return result;
    }

    @SuppressWarnings("unchecked")
    private void copyObjectList(List<Map<String, Object>> target, Object source)
    {
        target.clear();
        if (!(source instanceof List<?> list))
        {
            return;
        }
        for (Object item : list)
        {
            if (item instanceof Map<?, ?> map)
            {
                Map<String, Object> row = new LinkedHashMap<>();
                for (Map.Entry<?, ?> entry : map.entrySet())
                {
                    row.put(String.valueOf(entry.getKey()), entry.getValue());
                }
                target.add(row);
            }
        }
    }

    private void copyStringList(List<String> target, Object source)
    {
        target.clear();
        if (!(source instanceof List<?> list))
        {
            return;
        }
        for (Object item : list)
        {
            if (item == null)
            {
                continue;
            }
            String value = String.valueOf(item);
            if (!value.isBlank() && !target.contains(value))
            {
                target.add(value);
            }
        }
    }

    private int queueSize()
    {
        synchronized (queue)
        {
            return queue.size();
        }
    }

    private void noteError(String scope, Exception e)
    {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("scope", scope);
        payload.put("message", e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage());
        payload.put("timestamp", Instant.now());
        recentErrors.add(0, payload);
        while (recentErrors.size() > 50)
        {
            recentErrors.remove(recentErrors.size() - 1);
        }
        auditLogger.log("passive.ai", scope, payload.get("message").toString(), false);
    }

    private boolean containsAny(String value, String... needles)
    {
        for (String needle : needles)
        {
            if (value.contains(needle))
            {
                return true;
            }
        }
        return false;
    }

    private String stringValue(Object value)
    {
        return value == null ? "" : String.valueOf(value);
    }

    private String defaultIfBlank(String value, String fallback)
    {
        return value == null || value.isBlank() ? fallback : value;
    }

    private String safe(String value)
    {
        return value == null ? "" : value;
    }

    private int integerValue(Object value, int fallback)
    {
        if (value instanceof Number number)
        {
            return number.intValue();
        }
        try
        {
            return value == null ? fallback : Integer.parseInt(String.valueOf(value));
        }
        catch (RuntimeException ignored)
        {
            return fallback;
        }
    }

    private boolean isSuccess(int statusCode)
    {
        return statusCode == 200 || statusCode == 201 || statusCode == 202 || statusCode == 204 || statusCode == 206;
    }

    private boolean containsAuthHeader(HttpRequest request)
    {
        return request.hasHeader("Authorization")
            || request.hasHeader("Cookie")
            || request.hasHeader("X-Api-Key")
            || request.hasHeader("X-Auth-Token");
    }

    private boolean materiallyDifferent(String current, String baseline)
    {
        if (current.isBlank() || baseline.isBlank())
        {
            return false;
        }
        if (current.equals(baseline))
        {
            return false;
        }
        int delta = Math.abs(current.length() - baseline.length());
        return delta > 24 || similarityPrefix(current, baseline) < 0.80d;
    }

    private boolean booleanDifference(String current, String baseline)
    {
        if (current.isBlank() || baseline.isBlank() || current.equals(baseline))
        {
            return false;
        }
        return containsAny(current, "0 results", "no results", "empty", "false")
            || containsAny(baseline, "0 results", "no results", "empty", "false")
            || similarityPrefix(current, baseline) < 0.70d;
    }

    private double similarityPrefix(String left, String right)
    {
        int limit = Math.min(left.length(), right.length());
        if (limit == 0)
        {
            return 0.0d;
        }
        int same = 0;
        for (int index = 0; index < limit; index++)
        {
            if (left.charAt(index) != right.charAt(index))
            {
                break;
            }
            same++;
        }
        return same / (double) limit;
    }

    private String oobNote(PassiveAiScanTask task)
    {
        for (Map<String, Object> action : task.getExecutedActions())
        {
            if (!"start_single_oob_probe".equals(stringValue(action.get("type"))))
            {
                continue;
            }
            return Boolean.TRUE.equals(action.get("verified"))
                ? "Collaborator interaction observed"
                : "No collaborator interaction observed yet";
        }
        return "No OOB probe dispatched";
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
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", entry.getId());
            row.put("timestamp", entry.getTimestamp());
            row.put("method", entry.getMethod());
            row.put("url", entry.getUrl());
            row.put("host", entry.getHost());
            row.put("statusCode", entry.getStatusCode());
            refs.add(row);
        }
        return refs;
    }

    private List<String> projectConcreteUrlExamples(EndpointAggregate aggregate)
    {
        Set<String> urls = new LinkedHashSet<>();
        for (HistoryEntry entry : aggregate.getSampleRequests())
        {
            if (entry != null && entry.getUrl() != null && !entry.getUrl().isBlank())
            {
                urls.add(entry.getUrl());
            }
        }
        return new ArrayList<>(urls);
    }

    private List<Map<String, Object>> projectEntitySightings(EndpointAggregate aggregate)
    {
        Map<String, EntityAccumulator> sightings = new LinkedHashMap<>();
        List<PathBinding> bindings = pathBindings(aggregate.getFingerprint().getNormalizedPath());
        for (HistoryEntry entry : aggregate.getSampleRequests())
        {
            if (entry == null)
            {
                continue;
            }
            addPathSightings(sightings, bindings, entry);
            addRequestParameterSightings(sightings, entry);
        }
        List<Map<String, Object>> payload = new ArrayList<>();
        sightings.values().stream()
            .sorted(Comparator.comparing(EntityAccumulator::name).thenComparing(EntityAccumulator::value))
            .forEach(item -> payload.add(item.toMap()));
        return payload;
    }

    private Map<String, Object> buildRequestChain(List<HistoryEntry> history, String requestId, int maxDepth, int maxNodes)
    {
        HistoryEntry seed = findHistory(history, requestId);
        if (seed == null)
        {
            return Map.of("seedEntities", List.of(), "chain", List.of(), "replayOrder", List.of());
        }

        Map<String, List<ObservedEntity>> byHistoryId = new LinkedHashMap<>();
        for (HistoryEntry entry : history)
        {
            byHistoryId.put(entry.getId(), extractObservedEntities(entry));
        }

        List<ObservedEntity> seedEntities = byHistoryId.getOrDefault(seed.getId(), List.of());
        Set<String> visited = new LinkedHashSet<>();
        visited.add(seed.getId());
        Set<String> frontierValues = new LinkedHashSet<>();
        for (ObservedEntity entity : seedEntities)
        {
            frontierValues.add(entity.value());
        }

        List<Map<String, Object>> chain = new ArrayList<>();
        for (int depth = 1; depth <= maxDepth && !frontierValues.isEmpty() && chain.size() < maxNodes; depth++)
        {
            Set<String> next = new LinkedHashSet<>();
            for (HistoryEntry candidate : history)
            {
                if (visited.contains(candidate.getId()) || chain.size() >= maxNodes)
                {
                    continue;
                }
                List<ObservedEntity> observed = byHistoryId.getOrDefault(candidate.getId(), List.of());
                List<Map<String, Object>> shared = sharedEntities(frontierValues, observed);
                if (shared.isEmpty())
                {
                    continue;
                }
                visited.add(candidate.getId());
                chain.add(chainNode(seed, candidate, depth, shared));
                for (ObservedEntity entity : observed)
                {
                    next.add(entity.value());
                }
            }
            frontierValues = next;
        }

        chain.sort(Comparator.comparing(item -> String.valueOf(item.get("timestamp"))));
        List<String> replayOrder = new ArrayList<>();
        replayOrder.add(seed.getId());
        for (Map<String, Object> node : chain)
        {
            replayOrder.add(String.valueOf(node.get("id")));
        }

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("seedEntities", projectObservedEntities(seedEntities));
        payload.put("chain", chain);
        payload.put("replayOrder", replayOrder);
        return payload;
    }

    private HistoryEntry findHistory(List<HistoryEntry> history, String requestId)
    {
        if (requestId == null)
        {
            return null;
        }
        for (HistoryEntry entry : history)
        {
            if (requestId.equals(entry.getId()))
            {
                return entry;
            }
        }
        return null;
    }

    private List<ObservedEntity> extractObservedEntities(HistoryEntry entry)
    {
        Map<String, ObservedEntity> observed = new LinkedHashMap<>();
        HttpRequest request;
        try
        {
            request = requestFromEntry(entry);
        }
        catch (RuntimeException ignored)
        {
            return List.of();
        }

        List<PathBinding> bindings = pathBindings(extractPathFromHistoryEntry(entry));
        addPathObservedEntities(observed, bindings, entry);
        if (request == null)
        {
            return new ArrayList<>(observed.values());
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
            observed.putIfAbsent(semanticName + "|" + value + "|" + location, new ObservedEntity(semanticName, value, valueType, location));
        }
        return new ArrayList<>(observed.values());
    }

    private void addPathObservedEntities(Map<String, ObservedEntity> observed, List<PathBinding> bindings, HistoryEntry entry)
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
        String[] segments = splitPathSegments(concretePath);
        for (PathBinding binding : bindings)
        {
            if (binding.segmentIndex() >= segments.length)
            {
                continue;
            }
            String value = segments[binding.segmentIndex()];
            if (!isMeaningfulSightingValue(value, false))
            {
                continue;
            }
            observed.putIfAbsent(binding.name() + "|" + value + "|path", new ObservedEntity(binding.name(), value, binding.placeholder(), "path"));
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

    private List<Map<String, Object>> projectObservedEntities(List<ObservedEntity> observed)
    {
        List<Map<String, Object>> payload = new ArrayList<>();
        for (ObservedEntity entity : observed)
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
        Map<String, Object> node = new LinkedHashMap<>();
        node.put("id", candidate.getId());
        node.put("timestamp", candidate.getTimestamp());
        node.put("method", candidate.getMethod());
        node.put("url", candidate.getUrl());
        node.put("host", candidate.getHost());
        node.put("statusCode", candidate.getStatusCode());
        node.put("depth", depth);
        node.put("sharedEntities", shared);
        node.put("sameHost", Objects.equals(seed.getHost(), candidate.getHost()));
        if (seed.getTimestamp() != null && candidate.getTimestamp() != null)
        {
            node.put("deltaMsFromSeed", candidate.getTimestamp().toEpochMilli() - seed.getTimestamp().toEpochMilli());
        }
        return node;
    }

    private List<PathBinding> pathBindings(String path)
    {
        String[] normalizedSegments = splitPathSegments(path);
        List<PathBinding> bindings = new ArrayList<>();
        Set<String> used = new LinkedHashSet<>();
        int ordinal = 1;
        for (int index = 0; index < normalizedSegments.length; index++)
        {
            String segment = normalizedSegments[index];
            if (!isPlaceholderSegment(segment))
            {
                continue;
            }
            String placeholder = segment.substring(1, segment.length() - 1);
            String name = dedupeName(used, inferPathParameterName(normalizedSegments, index, placeholder, ordinal));
            used.add(name);
            bindings.add(new PathBinding(index, placeholder, name));
            ordinal++;
        }
        return bindings;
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

    private void addPathSightings(Map<String, EntityAccumulator> sightings, List<PathBinding> bindings, HistoryEntry entry)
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
        for (PathBinding binding : bindings)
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
            recordEntitySighting(sightings, binding.name(), value, "path", binding.placeholder(), entry);
        }
    }

    private void addRequestParameterSightings(Map<String, EntityAccumulator> sightings, HistoryEntry entry)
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
        Map<String, EntityAccumulator> sightings,
        String name,
        String value,
        String location,
        String valueType,
        HistoryEntry entry
    )
    {
        String key = name + "|" + value;
        EntityAccumulator accumulator = sightings.computeIfAbsent(key, ignored -> new EntityAccumulator(name, value, valueType));
        accumulator.add(location, entry);
    }

    private boolean isMeaningfulSightingValue(String value, boolean sensitive)
    {
        if (value == null || value.isBlank() || sensitive)
        {
            return false;
        }
        if (value.length() > 128)
        {
            return false;
        }
        return !value.contains("\r") && !value.contains("\n");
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
        StringBuilder cleaned = new StringBuilder();
        int readable = 0;
        String trimmed = rawName.trim();
        for (int index = 0; index < trimmed.length(); index++)
        {
            char current = trimmed.charAt(index);
            if (Character.isISOControl(current))
            {
                continue;
            }
            if (Character.isLetterOrDigit(current) || current == '_' || current == '-' || current == '.' || current == '$' || current == '[' || current == ']')
            {
                cleaned.append(current);
                readable++;
            }
            else
            {
                cleaned.append(' ');
            }
        }
        if (readable < Math.max(2, trimmed.length() / 3))
        {
            return "value";
        }
        String camel = toCamelCase(cleaned.toString().trim());
        return camel.isBlank() ? "value" : camel;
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
        if (value.startsWith("http://") || value.startsWith("https://"))
        {
            return "url";
        }
        return "string";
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

    private void replaceList(List<Map<String, Object>> target, List<Map<String, Object>> source)
    {
        target.clear();
        target.addAll(source);
    }

    private void replaceStringList(List<String> target, List<String> source)
    {
        target.clear();
        target.addAll(source);
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> castMapList(Object raw)
    {
        if (!(raw instanceof List<?> list))
        {
            return List.of();
        }
        List<Map<String, Object>> result = new ArrayList<>();
        for (Object item : list)
        {
            if (item instanceof Map<?, ?> map)
            {
                Map<String, Object> row = new LinkedHashMap<>();
                for (Map.Entry<?, ?> entry : map.entrySet())
                {
                    row.put(String.valueOf(entry.getKey()), entry.getValue());
                }
                result.add(row);
            }
        }
        return result;
    }

    @SuppressWarnings("unchecked")
    private List<String> castStringList(Object raw)
    {
        if (!(raw instanceof List<?> list))
        {
            return List.of();
        }
        List<String> result = new ArrayList<>();
        for (Object item : list)
        {
            if (item != null)
            {
                result.add(String.valueOf(item));
            }
        }
        return result;
    }

    private record PathBinding(int segmentIndex, String placeholder, String name)
    {
    }

    private record ObservedEntity(String name, String value, String valueType, String location)
    {
    }

    private static final class EntityAccumulator
    {
        private final String name;
        private final String value;
        private final String valueType;
        private final Set<String> locations = new LinkedHashSet<>();
        private final Set<String> historyIds = new LinkedHashSet<>();
        private final Set<String> urls = new LinkedHashSet<>();

        private EntityAccumulator(String name, String value, String valueType)
        {
            this.name = name;
            this.value = value;
            this.valueType = valueType;
        }

        private void add(String location, HistoryEntry entry)
        {
            locations.add(location);
            if (entry != null)
            {
                if (entry.getId() != null && !entry.getId().isBlank())
                {
                    historyIds.add(entry.getId());
                }
                if (entry.getUrl() != null && !entry.getUrl().isBlank())
                {
                    urls.add(entry.getUrl());
                }
            }
        }

        private String name()
        {
            return name;
        }

        private String value()
        {
            return value;
        }

        private Map<String, Object> toMap()
        {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("name", name);
            row.put("value", value);
            row.put("valueType", valueType);
            row.put("locations", new ArrayList<>(locations));
            row.put("historyIds", new ArrayList<>(historyIds));
            row.put("urls", new ArrayList<>(urls));
            return row;
        }
    }

    private static final class EndpointRunState
    {
        private String lastSignature = "";
        private long lastEnqueuedEpochMs;
        private long lastCompletedEpochMs;
        private int analysisCount;
    }
}
