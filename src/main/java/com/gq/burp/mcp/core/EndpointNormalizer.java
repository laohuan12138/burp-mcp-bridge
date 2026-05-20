package com.gq.burp.mcp.core;

import burp.api.montoya.http.message.params.ParsedHttpParameter;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.gq.burp.mcp.model.EndpointFingerprint;

import java.net.URI;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

public class EndpointNormalizer
{
    private static final Pattern UUID = Pattern.compile("(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$");
    private static final Pattern OBJECT_ID = Pattern.compile("^[0-9a-fA-F]{24}$");
    private static final Pattern INT = Pattern.compile("^\\d+$");
    private static final Pattern LONG_TOKEN = Pattern.compile("^[A-Za-z0-9_\\-.]{20,}$");
    private static final Pattern TIMESTAMP = Pattern.compile("^\\d{10,13}$");

    private final ObjectMapper mapper;

    public EndpointNormalizer(ObjectMapper mapper)
    {
        this.mapper = mapper;
    }

    public EndpointFingerprint fingerprint(HttpRequest request)
    {
        String normalizedPath = normalizePath(request.url());
        String paramSchema = schemaFor(request);
        String authContext = detectAuthContext(request);
        String contentType = request.contentType() == null ? "unknown" : request.contentType().toString();
        return new EndpointFingerprint(request.method(), normalizedPath, sha256(paramSchema), contentType, authContext);
    }

    public String normalizePath(String url)
    {
        String path = URI.create(url).getPath();
        String[] parts = path.split("/");
        List<String> normalized = new ArrayList<>();
        for (String part : parts)
        {
            if (part.isEmpty())
            {
                continue;
            }
            normalized.add(normalizeSegment(part));
        }
        return "/" + String.join("/", normalized);
    }

    public String schemaFor(HttpRequest request)
    {
        List<String> keys = new ArrayList<>();
        for (ParsedHttpParameter parameter : request.parameters())
        {
            keys.add(parameter.type() + ":" + parameter.name());
        }

        String body = request.bodyToString();
        if (body != null && request.contentType() != null && request.contentType().toString().toLowerCase(Locale.ROOT).contains("json"))
        {
            try
            {
                JsonNode root = mapper.readTree(body);
                extractJsonKeys(root, "", keys);
            }
            catch (Exception ignored)
            {
                keys.add("body:raw");
            }
        }

        Collections.sort(keys);
        return String.join(",", keys);
    }

    public String detectAuthContext(HttpRequest request)
    {
        if (request.hasHeader("Authorization"))
        {
            String value = request.headerValue("Authorization");
            if (value != null && value.toLowerCase(Locale.ROOT).startsWith("bearer"))
            {
                return "bearer";
            }
            return "authorization-header";
        }
        if (request.hasHeader("X-API-Key"))
        {
            return "api-key";
        }
        if (request.hasHeader("Cookie"))
        {
            return "cookie-session";
        }
        return "anonymous";
    }

    private void extractJsonKeys(JsonNode node, String prefix, List<String> keys)
    {
        if (node == null)
        {
            return;
        }
        if (node.isObject())
        {
            Iterator<String> fieldNames = node.fieldNames();
            while (fieldNames.hasNext())
            {
                String field = fieldNames.next();
                String next = prefix.isEmpty() ? field : prefix + "." + field;
                keys.add("json:" + next);
                extractJsonKeys(node.get(field), next, keys);
            }
        }
        else if (node.isArray() && node.size() > 0)
        {
            extractJsonKeys(node.get(0), prefix + "[]", keys);
        }
    }

    private String normalizeSegment(String segment)
    {
        if (UUID.matcher(segment).matches())
        {
            return "{uuid}";
        }
        if (OBJECT_ID.matcher(segment).matches())
        {
            return "{objectId}";
        }
        if (TIMESTAMP.matcher(segment).matches())
        {
            return "{ts}";
        }
        if (INT.matcher(segment).matches())
        {
            return "{int}";
        }
        if (LONG_TOKEN.matcher(segment).matches())
        {
            return "{token}";
        }
        return segment;
    }

    private String sha256(String input)
    {
        try
        {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(input.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            StringBuilder builder = new StringBuilder();
            for (byte b : digest)
            {
                builder.append(String.format("%02x", b));
            }
            return builder.toString();
        }
        catch (Exception e)
        {
            throw new IllegalStateException("Unable to hash parameter schema", e);
        }
    }
}

