package com.gq.burp.mcp.ai;

import com.gq.burp.mcp.model.EndpointAggregate;
import com.gq.burp.mcp.model.HistoryEntry;
import com.gq.burp.mcp.model.ParamDescriptor;
import com.gq.burp.mcp.model.ResponseDescriptor;
import com.gq.burp.mcp.util.Jsons;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public class PromptPolicyEngine
{
    private final WebRiskRouter riskRouter = new WebRiskRouter();
    private final WebPromptCatalog promptCatalog = new WebPromptCatalog();

    public Map<String, Object> buildAnalysisInput(EndpointAggregate aggregate)
    {
        return buildAnalysisInput(aggregate, Map.of());
    }

    public Map<String, Object> buildAnalysisInput(EndpointAggregate aggregate, Map<String, Object> supplementalContext)
    {
        List<WebRiskRouter.DomainDecision> domains = riskRouter.route(aggregate);
        Map<String, Object> input = new LinkedHashMap<>();
        input.put("fingerprintId", aggregate.getFingerprint().toId());
        input.put("method", aggregate.getFingerprint().getMethod());
        input.put("normalizedPath", aggregate.getFingerprint().getNormalizedPath());
        input.put("contentType", aggregate.getFingerprint().getContentType());
        input.put("authContext", aggregate.getFingerprint().getAuthContext());
        input.put("statusCodes", aggregate.getStatusCodes());
        input.put("params", projectParams(aggregate));
        input.put("responseShape", projectResponse(aggregate.getResponseShape()));
        input.put("representativeRequest", representativeRequest(aggregate));
        input.put("representativeResponse", representativeResponse(aggregate));
        input.put("historyRefs", historyRefs(aggregate));
        input.put("selectedDomains", domains.stream().map(WebRiskRouter.DomainDecision::domain).toList());
        input.put("domainScores", domains.stream().map(decision -> Map.of(
            "domain", decision.domain(),
            "score", decision.score(),
            "reasons", decision.reasons()
        )).toList());
        input.put("riskLabels", collectRiskLabels(domains));
        input.put("attackSurfaceHints", riskRouter.attackSurfaceHints(aggregate, domains));
        input.put("verificationPolicy", buildVerificationPolicy(domains));
        input.put("template", selectTemplate(aggregate));
        if (supplementalContext != null)
        {
            input.putAll(supplementalContext);
        }
        return input;
    }

    public String selectTemplate(EndpointAggregate aggregate)
    {
        List<WebRiskRouter.DomainDecision> domains = riskRouter.route(aggregate);
        if (domains.isEmpty())
        {
            return aggregate.getParams().isEmpty() ? "no-parameter-authorization" : "generic-parameter-analysis";
        }
        return domains.get(0).domain();
    }

    public String buildPrompt(EndpointAggregate aggregate)
    {
        return buildPrompt(aggregate, Map.of());
    }

    public String buildPrompt(EndpointAggregate aggregate, Map<String, Object> supplementalContext)
    {
        Map<String, Object> input = buildAnalysisInput(aggregate, supplementalContext);
        @SuppressWarnings("unchecked")
        List<String> selectedDomains = (List<String>) input.get("selectedDomains");
        List<String> domainSections = new ArrayList<>();
        for (String domain : selectedDomains)
        {
            WebPromptCatalog.DomainPrompt prompt = promptCatalog.get(domain);
            if (prompt == null)
            {
                continue;
            }
            domainSections.add("""
                Domain: %s
                Goal:
                - %s
                Thinking instructions:
                %s
                Safe checks:
                %s
                Approval checks:
                %s
                Verification signals:
                %s
                Reporting threshold:
                - %s
                """.formatted(
                prompt.domain(),
                prompt.goal(),
                bullets(prompt.thinkingInstructions()),
                bullets(prompt.safeChecks()),
                bullets(prompt.approvalChecks()),
                bullets(prompt.verificationSignals()),
                prompt.reportingThreshold()
            ));
        }

        String domainPromptBlock = domainSections.isEmpty()
            ? """
                Domain: generic-web
                Goal:
                - Review web input handling, authorization boundaries, and sensitive response exposure.
                Thinking instructions:
                - Prefer low-noise analysis first.
                - If the endpoint has no parameters, focus on authorization and sensitive exposure rather than meaningless injection.
                Safe checks:
                - Only recommend actions from the whitelist.
                Approval checks:
                - Treat aggressive payload families as approval-only.
                Verification signals:
                - Report only from concrete response or callback evidence.
                Reporting threshold:
                - Do not report from naming heuristics alone.
                """
            : String.join("\n", domainSections);

        return """
            You are a web security testing agent. Your goal is to analyze web/API endpoints with high value, low noise, and verification-first reasoning.
            You must return structured JSON only. Do not output prose outside the JSON object.

            Base system rules:
            - Prefer staged reasoning: identify likely web risk domains, propose only low-noise checks first, then define verification requirements.
            - Never assume a vulnerability exists without a verification path.
            - Do not recommend destructive payloads in auto-executable actions.
            - Do not perform or suggest unlimited fuzzing.
            - Only use action types from the whitelist below.
            - If an endpoint has no parameters, do not invent meaningless injection checks; focus on authorization, resource exposure, method control, and sensitive responses.
            - Cloud/container checks are allowed only when the web surface clearly signals those domains.
            - Treat SQLi, RCE-like checks, batch OOB, and wide enumeration as approval-oriented or verification-gated.

            Allowed action whitelist:
            - replay_without_optional_header
            - swap_id_with_known_example
            - toggle_http_method
            - replace_download_like_param_with_safe_probe
            - replace_path_like_param_with_traversal_probe
            - start_single_oob_probe
            - send_single_low_impact_injection_probe

            Domain prompts and methods:
            %s

            Approval-only examples:
            - bulk_oob_probe
            - aggressive_sqli_payload
            - aggressive_rce_payload
            - wide_object_enumeration
            - state_changing_mutation

            Output must be one JSON object and include at least these fields:
            - summary
            - endpointRisk
            - riskLabels
            - confidence
            - interestingParameters
            - attackSurfaceHints
            - proposedChecks
            - proposedActions
            - autoExecutableActions
            - approvalRequiredActions
            - verificationPlan
            - evidenceHints
            - reportableOnlyIf

            Actions in proposedActions / autoExecutableActions / approvalRequiredActions must include:
            - type
            - risk
            - reason
            - targetParameter
            - expectedSignal
            - domain

            verificationPlan entries should include:
            - domain
            - requiredSignals
            - optionalSignals
            - minimumEvidenceLevel
            - reportabilityRule

            reportableOnlyIf should be a short list of explicit conditions that must be true before the finding should be reported.

            Endpoint context:
            %s
            """.formatted(domainPromptBlock, toJson(input));
    }

    public String fingerprintSignature(EndpointAggregate aggregate)
    {
        return sha256(aggregate.getFingerprint().toId() + "|" + aggregate.getCount() + "|" + aggregate.getLastSeen());
    }

    private List<Map<String, Object>> projectParams(EndpointAggregate aggregate)
    {
        List<Map<String, Object>> params = new ArrayList<>();
        for (ParamDescriptor descriptor : aggregate.getParams().values())
        {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("name", descriptor.getName());
            row.put("location", descriptor.getLocation());
            row.put("valueType", descriptor.getValueType());
            row.put("sensitive", descriptor.isSensitive());
            row.put("examples", descriptor.getExamples());
            params.add(row);
        }
        return params;
    }

    private Map<String, Object> projectResponse(ResponseDescriptor descriptor)
    {
        if (descriptor == null)
        {
            return Map.of();
        }
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("statusCode", descriptor.getStatusCode());
        row.put("contentType", descriptor.getContentType());
        row.put("schemaSummary", descriptor.getSchemaSummary());
        row.put("errorSignature", descriptor.getErrorSignature());
        row.put("keyPaths", descriptor.getKeyPaths());
        row.put("piiFlags", descriptor.getPiiFlags());
        return row;
    }

    private Map<String, Object> representativeRequest(EndpointAggregate aggregate)
    {
        if (aggregate.getSampleRequests().isEmpty())
        {
            return Map.of();
        }
        HistoryEntry entry = aggregate.getSampleRequests().get(0);
        return Map.of(
            "historyId", entry.getId(),
            "url", entry.getUrl(),
            "method", entry.getMethod(),
            "requestRaw", entry.getRequestRaw()
        );
    }

    private Map<String, Object> representativeResponse(EndpointAggregate aggregate)
    {
        if (aggregate.getSampleRequests().isEmpty())
        {
            return Map.of();
        }
        HistoryEntry entry = aggregate.getSampleRequests().get(0);
        return Map.of(
            "historyId", entry.getId(),
            "statusCode", entry.getStatusCode(),
            "mimeType", entry.getMimeType(),
            "responseRaw", entry.getResponseRaw()
        );
    }

    private List<Map<String, Object>> historyRefs(EndpointAggregate aggregate)
    {
        List<Map<String, Object>> refs = new ArrayList<>();
        for (HistoryEntry entry : aggregate.getSampleRequests())
        {
            refs.add(Map.of(
                "id", entry.getId(),
                "url", entry.getUrl(),
                "statusCode", entry.getStatusCode(),
                "mimeType", entry.getMimeType()
            ));
        }
        return refs;
    }

    private String toJson(Object value)
    {
        try
        {
            return Jsons.MAPPER.writerWithDefaultPrettyPrinter().writeValueAsString(value);
        }
        catch (Exception e)
        {
            return "{}";
        }
    }

    private String sha256(String value)
    {
        try
        {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] bytes = digest.digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder builder = new StringBuilder();
            for (byte current : bytes)
            {
                builder.append(String.format("%02x", current));
            }
            return builder.toString();
        }
        catch (Exception e)
        {
            return Integer.toHexString(value.hashCode());
        }
    }

    private String safe(String value)
    {
        return value == null ? "" : value;
    }

    private List<String> collectRiskLabels(List<WebRiskRouter.DomainDecision> domains)
    {
        List<String> labels = new ArrayList<>();
        for (WebRiskRouter.DomainDecision decision : domains)
        {
            WebPromptCatalog.DomainPrompt prompt = promptCatalog.get(decision.domain());
            if (prompt == null)
            {
                labels.add(decision.domain());
                continue;
            }
            for (String label : prompt.riskLabels())
            {
                if (!labels.contains(label))
                {
                    labels.add(label);
                }
            }
        }
        return labels;
    }

    private List<Map<String, Object>> buildVerificationPolicy(List<WebRiskRouter.DomainDecision> domains)
    {
        List<Map<String, Object>> policies = new ArrayList<>();
        for (WebRiskRouter.DomainDecision decision : domains)
        {
            WebPromptCatalog.DomainPrompt prompt = promptCatalog.get(decision.domain());
            if (prompt == null)
            {
                continue;
            }
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("domain", prompt.domain());
            row.put("requiredSignals", prompt.verificationSignals());
            row.put("optionalSignals", prompt.safeChecks());
            row.put("minimumEvidenceLevel", minimumEvidenceLevel(prompt.domain()));
            row.put("reportabilityRule", prompt.reportingThreshold());
            policies.add(row);
        }
        return policies;
    }

    private String minimumEvidenceLevel(String domain)
    {
        return switch (domain)
        {
            case "authorization-idor", "auth-session-role-tenant" -> "access-boundary-difference";
            case "sqli-input-validation" -> "database-error-or-behaviour-difference";
            case "download-path-traversal", "cloud-storage-metadata" -> "content-disclosure";
            case "ssrf-oob" -> "oob-or-direct-internal-content";
            case "container-internal-admin" -> "internal-admin-content";
            default -> "concrete-response-signal";
        };
    }

    private String bullets(List<String> values)
    {
        if (values == null || values.isEmpty())
        {
            return "- none";
        }
        return values.stream()
            .map(value -> "- " + value)
            .reduce((left, right) -> left + "\n" + right)
            .orElse("- none");
    }
}
