package com.gq.burp.mcp.security;

public enum AccessLevel
{
    READ_ONLY,
    OPERATOR,
    ACTIVE_SECURITY;

    public boolean allows(AccessLevel required)
    {
        return ordinal() >= required.ordinal();
    }
}

