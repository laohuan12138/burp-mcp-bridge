package com.gq.burp.mcp.security;

import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.gq.burp.mcp.config.PluginConfig;

import java.util.ArrayList;
import java.util.List;

public class Redactor
{
    private final PluginConfig config;

    public Redactor(PluginConfig config)
    {
        this.config = config;
    }

    public String redactRequest(HttpRequest request)
    {
        if (request == null)
        {
            return "";
        }

        String raw = request.toString();
        for (String header : config.getRedactedHeaders())
        {
            raw = raw.replaceAll("(?im)^(" + java.util.regex.Pattern.quote(header) + "\\s*:\\s*).*$", "$1<redacted>");
        }
        return raw;
    }

    public String redactResponse(HttpResponse response)
    {
        if (response == null)
        {
            return "";
        }

        String raw = buildRawResponse(response);
        for (String header : config.getRedactedHeaders())
        {
            raw = raw.replaceAll("(?im)^(" + java.util.regex.Pattern.quote(header) + "\\s*:\\s*).*$", "$1<redacted>");
        }
        return raw;
    }

    private String buildRawResponse(HttpResponse response)
    {
        StringBuilder builder = new StringBuilder();
        builder.append(response.httpVersion())
            .append(' ')
            .append(response.statusCode())
            .append(' ')
            .append(response.reasonPhrase())
            .append("\r\n");

        List<String> headerLines = new ArrayList<>();
        for (HttpHeader header : response.headers())
        {
            headerLines.add(header.toString());
        }
        if (!headerLines.isEmpty())
        {
            builder.append(String.join("\r\n", headerLines));
        }
        builder.append("\r\n\r\n");

        String body = response.bodyToString();
        if (body != null && !body.isEmpty())
        {
            builder.append(body);
            return builder.toString();
        }

        String fallback = response.toString();
        if (fallback != null && !fallback.isBlank())
        {
            return fallback;
        }
        return builder.toString();
    }
}
