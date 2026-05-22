package com.gq.burp.mcp.ai;

import com.gq.burp.mcp.model.EndpointAggregate;
import com.gq.burp.mcp.model.ParamDescriptor;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

public final class WebRiskRouter
{
    public record DomainDecision(String domain, int score, List<String> reasons)
    {
    }

    public List<DomainDecision> route(EndpointAggregate aggregate)
    {
        List<DomainDecision> decisions = new ArrayList<>();
        ScoreBoard board = new ScoreBoard(aggregate);

        board.addIf(matchAny(board.allText, "download", "filename", "export"), "download-path-traversal", 92,
            "download/file/export semantics detected");
        board.addIf(matchAny(board.allText, "file", "path", "object", "key"), "download-path-traversal", 84,
            "file/path/object key indicator detected");

        board.addIf(matchAny(board.allText, "url", "callback", "redirect", "webhook", "image", "proxy", "fetch", "target"), "ssrf-oob", 88,
            "url/callback/fetch style parameter detected");

        board.addIf(matchAny(board.allText, "upload", "mime", "filename", "content-type"), "upload-content-validation", 78,
            "upload or content-type handling indicator detected");

        board.addIf(board.hasIdLikeParam || matchAny(board.path, "/{uuid}", "/{int}"), "authorization-idor", 83,
            "identifier-style parameter or resource path detected");
        board.addIf(matchAny(board.allText, "tenant", "role", "userid", "orderid", "projectid"), "authorization-idor", 78,
            "resource-scoped identifier naming detected");

        board.addIf(board.hasAnyParameters && matchAny(board.allText, "search", "filter", "sort", "keyword", "query", "where", "order", "name", "q"), "sqli-input-validation", 77,
            "search/filter/sort style input detected");
        board.addIf(board.hasAnyParameters && board.queryOrBodyParameterCount > 0, "sqli-input-validation", 48,
            "generic query/body input surface present");

        board.addIf(board.authHeavy || matchAny(board.allText, "auth", "login", "session", "token", "bearer", "csrf", "tenant", "role"), "auth-session-role-tenant", 74,
            "auth/session/tenant semantics detected");

        board.addIf(matchAny(board.allText, "s3", "oss", "cos", "bucket", "blob", "storage"), "cloud-storage-metadata", 82,
            "cloud storage semantics detected");
        board.addIf(matchAny(board.responseText, "x-amz", "blob.core.windows.net", "oss-", "cos.", "aliyuncs.com"), "cloud-storage-metadata", 88,
            "storage-specific response markers detected");
        board.addIf(matchAny(board.responseText, "latest/meta-data", "169.254.169.254", "instance-id", "iam/security-credentials"), "cloud-storage-metadata", 93,
            "cloud metadata markers detected");

        board.addIf(matchAny(board.allText, "actuator", "swagger", "metrics", "internal", "admin", "health", "debug", "k8s", "cluster", "registry"), "container-internal-admin", 79,
            "internal admin or cluster surface indicator detected");
        board.addIf(matchAny(board.responseText, "\"_links\"", "spring boot", "prometheus", "swagger", "openapi", "heap", "threaddump"), "container-internal-admin", 86,
            "admin/actuator style response marker detected");

        List<DomainDecision> selected = board.decisions().stream()
            .sorted(Comparator.comparingInt(DomainDecision::score).reversed())
            .limit(3)
            .toList();

        if (selected.isEmpty())
        {
            if (board.hasIdLikeParam || board.authHeavy || board.params.isEmpty())
            {
                return List.of(new DomainDecision("auth-session-role-tenant", 35, List.of("fallback authorization review for low-parameter endpoint")));
            }
            return List.of(new DomainDecision("sqli-input-validation", 30, List.of("fallback generic input review for parameterized endpoint")));
        }
        return selected;
    }

    public List<Map<String, Object>> attackSurfaceHints(EndpointAggregate aggregate, List<DomainDecision> decisions)
    {
        List<Map<String, Object>> hints = new ArrayList<>();
        for (DomainDecision decision : decisions)
        {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("domain", decision.domain());
            row.put("score", decision.score());
            row.put("reasons", decision.reasons());
            row.put("focusParameters", focusParametersForDomain(aggregate, decision.domain()));
            hints.add(row);
        }
        return hints;
    }

    private List<String> focusParametersForDomain(EndpointAggregate aggregate, String domain)
    {
        List<String> focused = new ArrayList<>();
        for (ParamDescriptor descriptor : aggregate.getParams().values())
        {
            String name = safe(descriptor.getName()).toLowerCase(Locale.ROOT);
            if (matchesDomain(name, domain))
            {
                focused.add(descriptor.getName());
            }
        }
        return focused.stream().distinct().limit(10).toList();
    }

    private boolean matchesDomain(String value, String domain)
    {
        return switch (domain)
        {
            case "authorization-idor" -> value.equals("id") || value.endsWith("id") || value.contains("uuid") || value.contains("gid") || value.contains("tenant");
            case "sqli-input-validation" -> matchAny(value, "search", "filter", "sort", "keyword", "query", "where", "order", "name", "q");
            case "download-path-traversal" -> matchAny(value, "download", "file", "path", "filename", "key", "object", "export");
            case "ssrf-oob" -> matchAny(value, "url", "callback", "redirect", "webhook", "image", "proxy", "fetch", "target");
            case "upload-content-validation" -> matchAny(value, "upload", "file", "filename", "mime", "content");
            case "auth-session-role-tenant" -> matchAny(value, "auth", "token", "session", "tenant", "role", "csrf");
            case "cloud-storage-metadata" -> matchAny(value, "bucket", "object", "blob", "storage", "key", "s3", "oss", "cos");
            case "container-internal-admin" -> matchAny(value, "internal", "admin", "health", "debug", "cluster", "registry");
            default -> false;
        };
    }

    private boolean matchAny(String value, String... needles)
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

    private String safe(String value)
    {
        return value == null ? "" : value;
    }

    private static final class ScoreBoard
    {
        private final Map<String, Integer> scores = new LinkedHashMap<>();
        private final Map<String, Set<String>> reasons = new LinkedHashMap<>();
        private final String path;
        private final String responseText;
        private final String allText;
        private final List<ParamDescriptor> params;
        private final boolean authHeavy;
        private final boolean hasAnyParameters;
        private final boolean hasIdLikeParam;
        private final int queryOrBodyParameterCount;

        private ScoreBoard(EndpointAggregate aggregate)
        {
            this.path = safe(aggregate.getFingerprint().getNormalizedPath()).toLowerCase(Locale.ROOT);
            this.responseText = safe(aggregate.getResponseShape() == null ? "" : aggregate.getResponseShape().getSchemaSummary()).toLowerCase(Locale.ROOT);
            this.params = new ArrayList<>(aggregate.getParams().values());
            StringBuilder all = new StringBuilder(path)
                .append('|')
                .append(safe(aggregate.getFingerprint().getAuthContext()).toLowerCase(Locale.ROOT))
                .append('|')
                .append(responseText);
            boolean idLike = false;
            int queryBodyCount = 0;
            for (ParamDescriptor descriptor : params)
            {
                String name = safe(descriptor.getName()).toLowerCase(Locale.ROOT);
                all.append('|').append(name);
                if (name.equals("id") || name.endsWith("id") || name.contains("uuid") || name.contains("gid"))
                {
                    idLike = true;
                }
                String location = safe(descriptor.getLocation()).toLowerCase(Locale.ROOT);
                if (location.contains("query") || location.contains("json") || location.contains("form") || location.contains("body"))
                {
                    queryBodyCount++;
                }
            }
            this.allText = all.toString();
            String auth = safe(aggregate.getFingerprint().getAuthContext()).toLowerCase(Locale.ROOT);
            this.authHeavy = auth.contains("cookie") || auth.contains("bearer") || auth.contains("csrf") || auth.contains("api-key");
            this.hasAnyParameters = !params.isEmpty();
            this.hasIdLikeParam = idLike;
            this.queryOrBodyParameterCount = queryBodyCount;
        }

        private void addIf(boolean condition, String domain, int score, String reason)
        {
            if (!condition)
            {
                return;
            }
            scores.merge(domain, score, Math::max);
            reasons.computeIfAbsent(domain, ignored -> new LinkedHashSet<>()).add(reason);
        }

        private List<DomainDecision> decisions()
        {
            List<DomainDecision> payload = new ArrayList<>();
            for (Map.Entry<String, Integer> entry : scores.entrySet())
            {
                payload.add(new DomainDecision(entry.getKey(), entry.getValue(), new ArrayList<>(reasons.getOrDefault(entry.getKey(), Set.of()))));
            }
            return payload;
        }

        private static String safe(String value)
        {
            return value == null ? "" : value;
        }
    }
}
