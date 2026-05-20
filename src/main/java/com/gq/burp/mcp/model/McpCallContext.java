package com.gq.burp.mcp.model;

import com.gq.burp.mcp.security.AccessLevel;

public class McpCallContext
{
    private final AccessLevel requestedAccessLevel;
    private final boolean confirmed;

    public McpCallContext(AccessLevel requestedAccessLevel, boolean confirmed)
    {
        this.requestedAccessLevel = requestedAccessLevel;
        this.confirmed = confirmed;
    }

    public AccessLevel getRequestedAccessLevel()
    {
        return requestedAccessLevel;
    }

    public boolean isConfirmed()
    {
        return confirmed;
    }
}

