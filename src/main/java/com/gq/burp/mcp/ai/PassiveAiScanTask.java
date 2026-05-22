package com.gq.burp.mcp.ai;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class PassiveAiScanTask
{
    private final String taskId;
    private final String fingerprintId;
    private final String normalizedPath;
    private final String method;
    private final String host;
    private final String requestId;
    private final Instant createdAt;
    private Instant updatedAt;
    private PassiveAiTaskStatus status;
    private String endpointRisk = "unknown";
    private String confidence = "unknown";
    private String summary = "";
    private String promptTemplate = "";
    private String rawModelResponse = "";
    private String errorMessage = "";
    private long inputTokens;
    private long outputTokens;
    private long totalTokens;
    private long cachedInputTokens;
    private boolean syncedToIssues;
    private boolean verificationConfirmed;
    private String verificationSummary = "";
    private final List<String> riskLabels = new ArrayList<>();
    private final List<Map<String, Object>> relatedHistoryRefs = new ArrayList<>();
    private final List<String> concreteUrlExamples = new ArrayList<>();
    private final List<Map<String, Object>> entitySightings = new ArrayList<>();
    private final List<Map<String, Object>> seedEntities = new ArrayList<>();
    private final List<Map<String, Object>> requestChain = new ArrayList<>();
    private final List<String> replayOrder = new ArrayList<>();
    private final List<Map<String, Object>> interestingParameters = new ArrayList<>();
    private final List<Map<String, Object>> attackSurfaceHints = new ArrayList<>();
    private final List<Map<String, Object>> proposedChecks = new ArrayList<>();
    private final List<Map<String, Object>> proposedActions = new ArrayList<>();
    private final List<Map<String, Object>> autoExecutableActions = new ArrayList<>();
    private final List<Map<String, Object>> approvalRequiredActions = new ArrayList<>();
    private final List<Map<String, Object>> verificationPlan = new ArrayList<>();
    private final List<Map<String, Object>> evidenceHints = new ArrayList<>();
    private final List<String> reportableOnlyIf = new ArrayList<>();
    private final List<Map<String, Object>> executedActions = new ArrayList<>();

    public PassiveAiScanTask(
        String taskId,
        String fingerprintId,
        String normalizedPath,
        String method,
        String host,
        String requestId
    )
    {
        this.taskId = taskId;
        this.fingerprintId = fingerprintId;
        this.normalizedPath = normalizedPath;
        this.method = method;
        this.host = host;
        this.requestId = requestId;
        this.createdAt = Instant.now();
        this.updatedAt = createdAt;
        this.status = PassiveAiTaskStatus.QUEUED;
    }

    public String getTaskId()
    {
        return taskId;
    }

    public String getFingerprintId()
    {
        return fingerprintId;
    }

    public String getNormalizedPath()
    {
        return normalizedPath;
    }

    public String getMethod()
    {
        return method;
    }

    public String getHost()
    {
        return host;
    }

    public String getRequestId()
    {
        return requestId;
    }

    public Instant getCreatedAt()
    {
        return createdAt;
    }

    public Instant getUpdatedAt()
    {
        return updatedAt;
    }

    public void touch()
    {
        updatedAt = Instant.now();
    }

    public PassiveAiTaskStatus getStatus()
    {
        return status;
    }

    public void setStatus(PassiveAiTaskStatus status)
    {
        this.status = status;
        touch();
    }

    public String getEndpointRisk()
    {
        return endpointRisk;
    }

    public void setEndpointRisk(String endpointRisk)
    {
        this.endpointRisk = endpointRisk == null ? "unknown" : endpointRisk;
        touch();
    }

    public String getSummary()
    {
        return summary;
    }

    public void setSummary(String summary)
    {
        this.summary = summary == null ? "" : summary;
        touch();
    }

    public String getConfidence()
    {
        return confidence;
    }

    public void setConfidence(String confidence)
    {
        this.confidence = confidence == null || confidence.isBlank() ? "unknown" : confidence;
        touch();
    }

    public String getPromptTemplate()
    {
        return promptTemplate;
    }

    public void setPromptTemplate(String promptTemplate)
    {
        this.promptTemplate = promptTemplate == null ? "" : promptTemplate;
        touch();
    }

    public String getRawModelResponse()
    {
        return rawModelResponse;
    }

    public void setRawModelResponse(String rawModelResponse)
    {
        this.rawModelResponse = rawModelResponse == null ? "" : rawModelResponse;
        touch();
    }

    public String getErrorMessage()
    {
        return errorMessage;
    }

    public void setErrorMessage(String errorMessage)
    {
        this.errorMessage = errorMessage == null ? "" : errorMessage;
        touch();
    }

    public long getInputTokens()
    {
        return inputTokens;
    }

    public long getOutputTokens()
    {
        return outputTokens;
    }

    public long getTotalTokens()
    {
        return totalTokens;
    }

    public long getCachedInputTokens()
    {
        return cachedInputTokens;
    }

    public void setTokenUsage(long inputTokens, long outputTokens, long totalTokens, long cachedInputTokens)
    {
        this.inputTokens = Math.max(0L, inputTokens);
        this.outputTokens = Math.max(0L, outputTokens);
        this.totalTokens = Math.max(0L, totalTokens);
        this.cachedInputTokens = Math.max(0L, cachedInputTokens);
        touch();
    }

    public boolean isSyncedToIssues()
    {
        return syncedToIssues;
    }

    public void setSyncedToIssues(boolean syncedToIssues)
    {
        this.syncedToIssues = syncedToIssues;
        touch();
    }

    public List<Map<String, Object>> getInterestingParameters()
    {
        return interestingParameters;
    }

    public List<String> getRiskLabels()
    {
        return riskLabels;
    }

    public List<Map<String, Object>> getRelatedHistoryRefs()
    {
        return relatedHistoryRefs;
    }

    public List<String> getConcreteUrlExamples()
    {
        return concreteUrlExamples;
    }

    public List<Map<String, Object>> getEntitySightings()
    {
        return entitySightings;
    }

    public List<Map<String, Object>> getSeedEntities()
    {
        return seedEntities;
    }

    public List<Map<String, Object>> getRequestChain()
    {
        return requestChain;
    }

    public List<String> getReplayOrder()
    {
        return replayOrder;
    }

    public List<Map<String, Object>> getAttackSurfaceHints()
    {
        return attackSurfaceHints;
    }

    public List<Map<String, Object>> getProposedChecks()
    {
        return proposedChecks;
    }

    public List<Map<String, Object>> getProposedActions()
    {
        return proposedActions;
    }

    public List<Map<String, Object>> getAutoExecutableActions()
    {
        return autoExecutableActions;
    }

    public List<Map<String, Object>> getApprovalRequiredActions()
    {
        return approvalRequiredActions;
    }

    public List<Map<String, Object>> getEvidenceHints()
    {
        return evidenceHints;
    }

    public List<Map<String, Object>> getVerificationPlan()
    {
        return verificationPlan;
    }

    public List<String> getReportableOnlyIf()
    {
        return reportableOnlyIf;
    }

    public List<Map<String, Object>> getExecutedActions()
    {
        return executedActions;
    }

    public boolean isVerificationConfirmed()
    {
        return verificationConfirmed;
    }

    public void setVerificationConfirmed(boolean verificationConfirmed)
    {
        this.verificationConfirmed = verificationConfirmed;
        touch();
    }

    public String getVerificationSummary()
    {
        return verificationSummary;
    }

    public void setVerificationSummary(String verificationSummary)
    {
        this.verificationSummary = verificationSummary == null ? "" : verificationSummary;
        touch();
    }

    public Map<String, Object> toMap(boolean includeRawReasoning)
    {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("taskId", taskId);
        payload.put("fingerprintId", fingerprintId);
        payload.put("normalizedPath", normalizedPath);
        payload.put("method", method);
        payload.put("host", host);
        payload.put("requestId", requestId);
        payload.put("status", status.name());
        payload.put("endpointRisk", endpointRisk);
        payload.put("confidence", confidence);
        payload.put("summary", summary);
        payload.put("promptTemplate", promptTemplate);
        payload.put("representativeUrl", concreteUrlExamples.isEmpty() ? "" : concreteUrlExamples.get(0));
        payload.put("representativeHistoryRef", relatedHistoryRefs.isEmpty() ? Map.of() : new LinkedHashMap<>(relatedHistoryRefs.get(0)));
        payload.put("riskLabels", new ArrayList<>(riskLabels));
        payload.put("relatedHistoryRefs", new ArrayList<>(relatedHistoryRefs));
        payload.put("concreteUrlExamples", new ArrayList<>(concreteUrlExamples));
        payload.put("entitySightings", new ArrayList<>(entitySightings));
        payload.put("seedEntities", new ArrayList<>(seedEntities));
        payload.put("requestChain", new ArrayList<>(requestChain));
        payload.put("replayOrder", new ArrayList<>(replayOrder));
        payload.put("interestingParameters", new ArrayList<>(interestingParameters));
        payload.put("attackSurfaceHints", new ArrayList<>(attackSurfaceHints));
        payload.put("proposedChecks", new ArrayList<>(proposedChecks));
        payload.put("proposedActions", new ArrayList<>(proposedActions));
        payload.put("autoExecutableActions", new ArrayList<>(autoExecutableActions));
        payload.put("approvalRequiredActions", new ArrayList<>(approvalRequiredActions));
        payload.put("verificationPlan", new ArrayList<>(verificationPlan));
        payload.put("executedActions", new ArrayList<>(executedActions));
        payload.put("evidenceHints", new ArrayList<>(evidenceHints));
        payload.put("reportableOnlyIf", new ArrayList<>(reportableOnlyIf));
        payload.put("syncedToIssues", syncedToIssues);
        payload.put("verificationConfirmed", verificationConfirmed);
        payload.put("verificationSummary", verificationSummary);
        payload.put("errorMessage", errorMessage);
        payload.put("tokenUsage", Map.of(
            "inputTokens", inputTokens,
            "outputTokens", outputTokens,
            "totalTokens", totalTokens,
            "cachedInputTokens", cachedInputTokens
        ));
        payload.put("createdAt", createdAt);
        payload.put("updatedAt", updatedAt);
        if (includeRawReasoning)
        {
            payload.put("rawModelResponse", rawModelResponse);
        }
        return payload;
    }
}
