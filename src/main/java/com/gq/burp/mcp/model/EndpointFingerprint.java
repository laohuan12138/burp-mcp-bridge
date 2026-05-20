package com.gq.burp.mcp.model;

import java.util.Objects;

public class EndpointFingerprint
{
    private final String method;
    private final String normalizedPath;
    private final String paramSchemaHash;
    private final String contentType;
    private final String authContext;

    public EndpointFingerprint(String method, String normalizedPath, String paramSchemaHash, String contentType, String authContext)
    {
        this.method = method;
        this.normalizedPath = normalizedPath;
        this.paramSchemaHash = paramSchemaHash;
        this.contentType = contentType;
        this.authContext = authContext;
    }

    public String getMethod() { return method; }
    public String getNormalizedPath() { return normalizedPath; }
    public String getParamSchemaHash() { return paramSchemaHash; }
    public String getContentType() { return contentType; }
    public String getAuthContext() { return authContext; }

    public String toId()
    {
        return method + "|" + normalizedPath + "|" + paramSchemaHash + "|" + contentType + "|" + authContext;
    }

    @Override
    public boolean equals(Object o)
    {
        if (this == o) return true;
        if (!(o instanceof EndpointFingerprint)) return false;
        EndpointFingerprint that = (EndpointFingerprint) o;
        return Objects.equals(toId(), that.toId());
    }

    @Override
    public int hashCode()
    {
        return Objects.hash(toId());
    }
}

