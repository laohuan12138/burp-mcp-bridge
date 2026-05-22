package com.gq.burp.mcp.core;

import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.gq.burp.mcp.config.PluginConfig;
import com.gq.burp.mcp.model.EndpointAggregate;
import com.gq.burp.mcp.model.EndpointFingerprint;
import com.gq.burp.mcp.model.HistoryEntry;
import com.gq.burp.mcp.model.ParamDescriptor;
import com.gq.burp.mcp.model.ResponseDescriptor;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

public class TrafficIntelligenceService
{
    private final PluginConfig config;
    private final ObjectMapper mapper;
    private final EndpointNormalizer normalizer;

    public TrafficIntelligenceService(PluginConfig config, ObjectMapper mapper)
    {
        this.config = config;
        this.mapper = mapper;
        this.normalizer = new EndpointNormalizer(mapper);
    }

    public List<HistoryEntry> searchHistory(List<HistoryEntry> entries, Map<String, Object> arguments)
    {
        List<HistoryEntry> result = new ArrayList<>();
        String host = stringArg(arguments, "host");
        String method = stringArg(arguments, "method");
        String pathLike = stringArg(arguments, "pathLike");
        String contentType = stringArg(arguments, "contentType");
        String source = stringArg(arguments, "source");
        String sortBy = stringArg(arguments, "sortBy");
        String sortDir = stringArg(arguments, "sortDir");
        Long sinceEpochMs = longArg(arguments, "sinceEpochMs");
        Long untilEpochMs = longArg(arguments, "untilEpochMs");
        Integer status = intArg(arguments, "status");

        for (HistoryEntry entry : entries)
        {
            if (host != null && !entry.getHost().contains(host))
            {
                continue;
            }
            if (method != null && !entry.getMethod().equalsIgnoreCase(method))
            {
                continue;
            }
            if (pathLike != null && !entry.getUrl().contains(pathLike))
            {
                continue;
            }
            if (contentType != null && (entry.getMimeType() == null || !entry.getMimeType().toLowerCase(Locale.ROOT).contains(contentType.toLowerCase(Locale.ROOT))))
            {
                continue;
            }
            if (source != null && (entry.getSource() == null || !entry.getSource().equalsIgnoreCase(source)))
            {
                continue;
            }
            if (status != null && entry.getStatusCode() != status)
            {
                continue;
            }
            if (sinceEpochMs != null && entry.getTimestamp() != null && entry.getTimestamp().toEpochMilli() < sinceEpochMs)
            {
                continue;
            }
            if (untilEpochMs != null && entry.getTimestamp() != null && entry.getTimestamp().toEpochMilli() > untilEpochMs)
            {
                continue;
            }
            result.add(entry);
        }
        sortHistory(result, sortBy, sortDir);
        return result;
    }

    public List<EndpointAggregate> filterAndSortEndpoints(List<EndpointAggregate> aggregates, Map<String, Object> arguments)
    {
        List<EndpointAggregate> result = new ArrayList<>();
        String host = stringArg(arguments, "host");
        String pathLike = stringArg(arguments, "pathLike");
        String method = stringArg(arguments, "method");
        String authContext = stringArg(arguments, "authContext");
        String sortBy = stringArg(arguments, "sortBy");
        String sortDir = stringArg(arguments, "sortDir");

        for (EndpointAggregate aggregate : aggregates)
        {
            if (host != null && aggregate.getSeenHosts().stream().noneMatch(item -> item != null && item.toLowerCase(Locale.ROOT).contains(host.toLowerCase(Locale.ROOT))))
            {
                continue;
            }
            if (pathLike != null && (aggregate.getFingerprint().getNormalizedPath() == null || !aggregate.getFingerprint().getNormalizedPath().contains(pathLike)))
            {
                continue;
            }
            if (method != null && (aggregate.getFingerprint().getMethod() == null || !aggregate.getFingerprint().getMethod().equalsIgnoreCase(method)))
            {
                continue;
            }
            if (authContext != null && (aggregate.getFingerprint().getAuthContext() == null || !aggregate.getFingerprint().getAuthContext().toLowerCase(Locale.ROOT).contains(authContext.toLowerCase(Locale.ROOT))))
            {
                continue;
            }
            result.add(aggregate);
        }

        sortEndpoints(result, sortBy, sortDir);
        return result;
    }

    public Map<String, EndpointAggregate> aggregate(List<HistoryEntry> entries)
    {
        Map<String, EndpointAggregate> aggregates = new LinkedHashMap<>();
        for (HistoryEntry entry : entries)
        {
            applyEntry(aggregates, entry);
        }
        return aggregates;
    }

    public Set<String> mergeAggregates(Map<String, EndpointAggregate> target, Map<String, EndpointAggregate> delta)
    {
        if (delta.isEmpty())
        {
            return Collections.emptySet();
        }

        java.util.LinkedHashSet<String> changedKeys = new java.util.LinkedHashSet<>();
        for (Map.Entry<String, EndpointAggregate> entry : delta.entrySet())
        {
            String key = entry.getKey();
            EndpointAggregate deltaAggregate = entry.getValue();
            EndpointAggregate targetAggregate = target.get(key);
            if (targetAggregate == null)
            {
                target.put(key, deltaAggregate);
                changedKeys.add(key);
                continue;
            }

            mergeAggregate(targetAggregate, deltaAggregate);
            changedKeys.add(key);
        }
        return changedKeys;
    }

    private void applyEntry(Map<String, EndpointAggregate> aggregates, HistoryEntry entry)
    {
        HttpRequest request = requestFromEntry(entry);
        EndpointFingerprint fingerprint = normalizer.fingerprint(request);
        String key = fingerprint.toId();
        EndpointAggregate aggregate = aggregates.computeIfAbsent(key, ignored -> new EndpointAggregate(fingerprint));

        if (aggregate.getSampleRequests().size() < config.getMaxSamplesPerEndpoint())
        {
            aggregate.getSampleRequests().add(entry);
        }
        aggregate.getSeenHosts().add(entry.getHost());
        aggregate.getStatusCodes().merge(entry.getStatusCode(), 1, Integer::sum);
        if (aggregate.getFirstSeen() == null || entry.getTimestamp().isBefore(aggregate.getFirstSeen()))
        {
            aggregate.setFirstSeen(entry.getTimestamp());
        }
        if (aggregate.getLastSeen() == null || entry.getTimestamp().isAfter(aggregate.getLastSeen()))
        {
            aggregate.setLastSeen(entry.getTimestamp());
        }
        aggregate.incrementCount();

        enrichParams(aggregate, request);
        aggregate.setResponseShape(describeResponse(entry));
    }

    private void mergeAggregate(EndpointAggregate target, EndpointAggregate delta)
    {
        for (HistoryEntry entry : delta.getSampleRequests())
        {
            if (target.getSampleRequests().size() >= config.getMaxSamplesPerEndpoint())
            {
                break;
            }
            target.getSampleRequests().add(entry);
        }
        target.getSeenHosts().addAll(delta.getSeenHosts());
        delta.getStatusCodes().forEach((code, count) -> target.getStatusCodes().merge(code, count, Integer::sum));
        if (target.getFirstSeen() == null
            || (delta.getFirstSeen() != null && delta.getFirstSeen().isBefore(target.getFirstSeen())))
        {
            target.setFirstSeen(delta.getFirstSeen());
        }
        if (target.getLastSeen() == null
            || (delta.getLastSeen() != null && delta.getLastSeen().isAfter(target.getLastSeen())))
        {
            target.setLastSeen(delta.getLastSeen());
        }
        target.setCount(target.getCount() + delta.getCount());

        delta.getParams().forEach((paramKey, deltaParam) ->
        {
            ParamDescriptor targetParam = target.getParams().computeIfAbsent(
                paramKey,
                ignored -> new ParamDescriptor(deltaParam.getName(), deltaParam.getLocation(), deltaParam.getValueType(), deltaParam.isSensitive())
            );
            for (String example : deltaParam.getExamples())
            {
                if (targetParam.getExamples().size() >= 5)
                {
                    break;
                }
                targetParam.getExamples().add(example);
            }
        });

        if (delta.getResponseShape() != null)
        {
            target.setResponseShape(delta.getResponseShape());
        }
    }

    public Map<String, Object> passiveAnalyze(HistoryEntry entry)
    {
        Map<String, Object> findings = new LinkedHashMap<>();
        String response = entry.getResponseRaw() == null ? "" : entry.getResponseRaw();
        String request = entry.getRequestRaw() == null ? "" : entry.getRequestRaw();

        findings.put("possibleSqlError", Pattern.compile("(?i)(sql syntax|ORA-\\d+|SQLITE_ERROR|postgresql)").matcher(response).find());
        findings.put("possibleDebugLeak", Pattern.compile("(?i)(stack trace|exception|traceback|java\\.lang\\.)").matcher(response).find());
        findings.put("possibleSensitiveData", Pattern.compile("(?i)(bearer\\s+[A-Za-z0-9\\-._~+/]+=*|api[_-]?key|password|secret)").matcher(response).find());
        findings.put("possibleCsrfGap", request.startsWith("POST ") && !request.toLowerCase(Locale.ROOT).contains("csrf"));
        return findings;
    }

    private void enrichParams(EndpointAggregate aggregate, HttpRequest request)
    {
        for (ParsedHttpParameter parameter : request.parameters())
        {
            String key = parameter.type() + ":" + parameter.name();
            String safeName = sanitizeDescriptorName(parameter.name(), "param");
            ParamDescriptor descriptor = aggregate.getParams().computeIfAbsent(
                key,
                ignored -> new ParamDescriptor(safeName, parameter.type().toString(), inferValueType(parameter.value()), isSensitive(parameter.name()))
            );
            if (descriptor.getExamples().size() < 5)
            {
                descriptor.getExamples().add(parameter.value());
            }
        }
    }

    private String sanitizeDescriptorName(String rawName, String fallback)
    {
        if (rawName == null)
        {
            return fallback;
        }
        String trimmed = rawName.trim();
        if (trimmed.isBlank())
        {
            return fallback;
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
            if (isReadableNameChar(current))
            {
                cleaned.append(current);
                readableCount++;
            }
        }

        String candidate = cleaned.toString().trim();
        if (candidate.isBlank())
        {
            return fallback;
        }
        if (readableCount < Math.max(2, trimmed.length() / 3))
        {
            return fallback;
        }
        return candidate;
    }

    private boolean isReadableNameChar(char value)
    {
        return Character.isLetterOrDigit(value)
            || value == '_'
            || value == '-'
            || value == '.'
            || value == '$'
            || value == '['
            || value == ']';
    }

    private ResponseDescriptor describeResponse(HistoryEntry entry)
    {
        ResponseDescriptor descriptor = new ResponseDescriptor(entry.getStatusCode(), entry.getMimeType());
        String raw = entry.getResponseRaw();
        if (raw == null || raw.isEmpty())
        {
            descriptor.setSchemaSummary("empty");
            return descriptor;
        }

        String body = extractBody(raw);
        if (body.trim().startsWith("{") || body.trim().startsWith("["))
        {
            try
            {
                JsonNode node = mapper.readTree(body);
                List<String> paths = new ArrayList<>();
                collectJsonPaths(node, "", paths);
                descriptor.getKeyPaths().addAll(paths);
                descriptor.setSchemaSummary("json:" + paths.size() + " key paths");
            }
            catch (Exception ignored)
            {
                descriptor.setSchemaSummary("text");
            }
        }
        else
        {
            descriptor.setSchemaSummary("text");
        }

        if (Pattern.compile("\\b\\d{11}\\b").matcher(body).find())
        {
            descriptor.getPiiFlags().add("phone");
        }
        if (Pattern.compile("[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+").matcher(body).find())
        {
            descriptor.getPiiFlags().add("email");
        }
        if (entry.getStatusCode() >= 400)
        {
            descriptor.setErrorSignature("http-" + entry.getStatusCode());
        }
        return descriptor;
    }

    private void collectJsonPaths(JsonNode node, String prefix, List<String> paths)
    {
        if (node == null)
        {
            return;
        }
        if (node.isObject())
        {
            node.fieldNames().forEachRemaining(field ->
            {
                String next = prefix.isEmpty() ? field : prefix + "." + field;
                paths.add(next);
                collectJsonPaths(node.get(field), next, paths);
            });
        }
        else if (node.isArray() && node.size() > 0)
        {
            collectJsonPaths(node.get(0), prefix + "[]", paths);
        }
    }

    private String inferValueType(String value)
    {
        if (value == null || value.isEmpty())
        {
            return "string";
        }
        if (value.matches("^-?\\d+$"))
        {
            return "int";
        }
        if (value.matches("^-?\\d+\\.\\d+$"))
        {
            return "float";
        }
        if ("true".equalsIgnoreCase(value) || "false".equalsIgnoreCase(value))
        {
            return "bool";
        }
        if (value.matches("(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"))
        {
            return "uuid";
        }
        return "string";
    }

    private boolean isSensitive(String name)
    {
        String n = name.toLowerCase(Locale.ROOT);
        return n.contains("token") || n.contains("password") || n.contains("secret") || n.contains("key");
    }

    private String extractBody(String rawResponse)
    {
        int split = rawResponse.indexOf("\r\n\r\n");
        if (split >= 0)
        {
            return rawResponse.substring(split + 4);
        }
        split = rawResponse.indexOf("\n\n");
        if (split >= 0)
        {
            return rawResponse.substring(split + 2);
        }
        return rawResponse;
    }

    private String stringArg(Map<String, Object> arguments, String key)
    {
        Object value = arguments.get(key);
        return value == null ? null : String.valueOf(value);
    }

    private Integer intArg(Map<String, Object> arguments, String key)
    {
        Object value = arguments.get(key);
        if (value == null)
        {
            return null;
        }
        return Integer.parseInt(String.valueOf(value));
    }

    private Long longArg(Map<String, Object> arguments, String key)
    {
        Object value = arguments.get(key);
        if (value == null)
        {
            return null;
        }
        return Long.parseLong(String.valueOf(value));
    }

    private void sortHistory(List<HistoryEntry> result, String sortBy, String sortDir)
    {
        String field = sortBy == null || sortBy.isBlank() ? "timestamp" : sortBy.trim().toLowerCase(Locale.ROOT);
        Comparator<HistoryEntry> comparator;
        switch (field)
        {
            case "status":
                comparator = Comparator.comparingInt(HistoryEntry::getStatusCode);
                break;
            case "host":
                comparator = Comparator.comparing(item -> safeString(item.getHost()));
                break;
            case "method":
                comparator = Comparator.comparing(item -> safeString(item.getMethod()));
                break;
            case "url":
                comparator = Comparator.comparing(item -> safeString(item.getUrl()));
                break;
            case "timestamp":
            default:
                comparator = Comparator.comparing(HistoryEntry::getTimestamp, Comparator.nullsLast(Comparator.naturalOrder()));
                break;
        }
        if (!"asc".equalsIgnoreCase(sortDir))
        {
            comparator = comparator.reversed();
        }
        result.sort(comparator);
    }

    private void sortEndpoints(List<EndpointAggregate> result, String sortBy, String sortDir)
    {
        String field = sortBy == null || sortBy.isBlank() ? "lastseen" : sortBy.trim().toLowerCase(Locale.ROOT);
        Comparator<EndpointAggregate> comparator;
        switch (field)
        {
            case "count":
                comparator = Comparator.comparingInt(EndpointAggregate::getCount);
                break;
            case "method":
                comparator = Comparator.comparing(item -> safeString(item.getFingerprint().getMethod()));
                break;
            case "path":
            case "normalizedpath":
                comparator = Comparator.comparing(item -> safeString(item.getFingerprint().getNormalizedPath()));
                break;
            case "firstseen":
                comparator = Comparator.comparing(EndpointAggregate::getFirstSeen, Comparator.nullsLast(Comparator.naturalOrder()));
                break;
            case "lastseen":
            default:
                comparator = Comparator.comparing(EndpointAggregate::getLastSeen, Comparator.nullsLast(Comparator.naturalOrder()));
                break;
        }
        if (!"asc".equalsIgnoreCase(sortDir))
        {
            comparator = comparator.reversed();
        }
        result.sort(comparator);
    }

    private String safeString(String value)
    {
        return value == null ? "" : value;
    }

    private HttpRequest requestFromEntry(HistoryEntry entry)
    {
        HttpService service = inferService(entry);
        try
        {
            HttpRequest request = HttpRequest.httpRequest(service, entry.getRequestRaw());
            if (request != null)
            {
                return request;
            }
        }
        catch (RuntimeException ignored)
        {
        }
        try
        {
            ParsedUrlParts parts = parseUrlParts(entry.getUrl());
            String baseUrl = (parts.secure() ? "https://" : "http://") + parts.host()
                + ((parts.secure() && parts.port() == 443) || (!parts.secure() && parts.port() == 80) ? "" : ":" + parts.port())
                + parts.pathAndQuery();
            return HttpRequest.httpRequestFromUrl(baseUrl).withMethod(entry.getMethod());
        }
        catch (RuntimeException ignored)
        {
            String path = extractRequestTarget(entry);
            return HttpRequest.httpRequest(service, entry.getMethod() + " " + path + " HTTP/1.1\r\nHost: " + entry.getHost() + "\r\n\r\n");
        }
    }

    private HttpService inferService(HistoryEntry entry)
    {
        try
        {
            ParsedUrlParts parts = parseUrlParts(entry.getUrl());
            return HttpService.httpService(parts.host(), parts.port(), parts.secure());
        }
        catch (RuntimeException ignored)
        {
            boolean secure = entry.getUrl() != null && entry.getUrl().toLowerCase(Locale.ROOT).startsWith("https://");
            return HttpService.httpService(entry.getHost(), secure ? 443 : 80, secure);
        }
    }

    private String extractRequestTarget(HistoryEntry entry)
    {
        if (entry.getRequestRaw() != null)
        {
            String[] lines = entry.getRequestRaw().split("\\r?\\n", 2);
            if (lines.length > 0)
            {
                String[] parts = lines[0].split(" ");
                if (parts.length >= 2 && !parts[1].isBlank())
                {
                    return parts[1];
                }
            }
        }
        try
        {
            return parseUrlParts(entry.getUrl()).pathAndQuery();
        }
        catch (RuntimeException ignored)
        {
            return "/";
        }
    }

    private ParsedUrlParts parseUrlParts(String value)
    {
        if (value == null || value.isBlank())
        {
            throw new IllegalArgumentException("URL is blank");
        }

        int schemeSeparator = value.indexOf("://");
        if (schemeSeparator <= 0)
        {
            throw new IllegalArgumentException("URL is missing scheme");
        }

        String scheme = value.substring(0, schemeSeparator).toLowerCase(Locale.ROOT);
        boolean secure = "https".equals(scheme);
        int authorityStart = schemeSeparator + 3;
        int pathStart = value.length();
        for (char delimiter : new char[]{'/', '?', '#'})
        {
            int index = value.indexOf(delimiter, authorityStart);
            if (index >= 0 && index < pathStart)
            {
                pathStart = index;
            }
        }

        String authority = value.substring(authorityStart, pathStart);
        if (authority.isBlank())
        {
            throw new IllegalArgumentException("URL authority is blank");
        }

        String host = authority;
        int port = secure ? 443 : 80;
        if (authority.startsWith("["))
        {
            int closeIndex = authority.indexOf(']');
            if (closeIndex > 0)
            {
                host = authority.substring(0, closeIndex + 1);
                if (closeIndex + 1 < authority.length() && authority.charAt(closeIndex + 1) == ':')
                {
                    port = parsePort(authority.substring(closeIndex + 2), port);
                }
            }
        }
        else
        {
            int colon = authority.lastIndexOf(':');
            if (colon > 0 && authority.indexOf(':') == colon)
            {
                host = authority.substring(0, colon);
                port = parsePort(authority.substring(colon + 1), port);
            }
        }

        String pathAndQuery = pathStart < value.length() ? value.substring(pathStart) : "/";
        if (pathAndQuery.isBlank())
        {
            pathAndQuery = "/";
        }

        return new ParsedUrlParts(host, port, secure, sanitizeRequestTarget(pathAndQuery));
    }

    private int parsePort(String raw, int fallback)
    {
        try
        {
            return Integer.parseInt(raw);
        }
        catch (NumberFormatException ignored)
        {
            return fallback;
        }
    }

    private String sanitizeRequestTarget(String value)
    {
        if (value == null || value.isBlank())
        {
            return "/";
        }
        StringBuilder builder = new StringBuilder(value.length());
        for (int index = 0; index < value.length(); index++)
        {
            char ch = value.charAt(index);
            if (isSafeRequestTargetChar(ch))
            {
                builder.append(ch);
            }
            else
            {
                byte[] bytes = String.valueOf(ch).getBytes(StandardCharsets.UTF_8);
                for (byte b : bytes)
                {
                    builder.append('%');
                    builder.append(String.format("%02X", b));
                }
            }
        }
        return builder.toString();
    }

    private boolean isSafeRequestTargetChar(char ch)
    {
        if (Character.isLetterOrDigit(ch))
        {
            return true;
        }
        return "-._~:/?#[\\]@!$&'()*+,;=%".indexOf(ch) >= 0;
    }

    private record ParsedUrlParts(String host, int port, boolean secure, String pathAndQuery)
    {
    }
}
