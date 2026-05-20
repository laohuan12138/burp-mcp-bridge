package com.gq.burp.mcp.model;

import java.time.Instant;

public class HistoryEntry
{
    private final String id;
    private final Instant timestamp;
    private final String host;
    private final String method;
    private final String url;
    private final int statusCode;
    private final String requestRaw;
    private final String responseRaw;
    private final String mimeType;
    private final String source;

    public HistoryEntry(String id, Instant timestamp, String host, String method, String url, int statusCode,
                        String requestRaw, String responseRaw, String mimeType, String source)
    {
        this.id = id;
        this.timestamp = timestamp;
        this.host = host;
        this.method = method;
        this.url = url;
        this.statusCode = statusCode;
        this.requestRaw = requestRaw;
        this.responseRaw = responseRaw;
        this.mimeType = mimeType;
        this.source = source;
    }

    public String getId() { return id; }
    public Instant getTimestamp() { return timestamp; }
    public String getHost() { return host; }
    public String getMethod() { return method; }
    public String getUrl() { return url; }
    public int getStatusCode() { return statusCode; }
    public String getRequestRaw() { return requestRaw; }
    public String getResponseRaw() { return responseRaw; }
    public String getMimeType() { return mimeType; }
    public String getSource() { return source; }
}

