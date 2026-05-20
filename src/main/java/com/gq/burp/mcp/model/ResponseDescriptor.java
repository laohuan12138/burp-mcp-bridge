package com.gq.burp.mcp.model;

import java.util.LinkedHashSet;
import java.util.Set;

public class ResponseDescriptor
{
    private final int statusCode;
    private final String contentType;
    private final Set<String> keyPaths = new LinkedHashSet<>();
    private final Set<String> piiFlags = new LinkedHashSet<>();
    private String schemaSummary;
    private String errorSignature;

    public ResponseDescriptor(int statusCode, String contentType)
    {
        this.statusCode = statusCode;
        this.contentType = contentType;
    }

    public int getStatusCode() { return statusCode; }
    public String getContentType() { return contentType; }
    public Set<String> getKeyPaths() { return keyPaths; }
    public Set<String> getPiiFlags() { return piiFlags; }
    public String getSchemaSummary() { return schemaSummary; }
    public void setSchemaSummary(String schemaSummary) { this.schemaSummary = schemaSummary; }
    public String getErrorSignature() { return errorSignature; }
    public void setErrorSignature(String errorSignature) { this.errorSignature = errorSignature; }
}

