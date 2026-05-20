package com.gq.burp.mcp.config;

import com.gq.burp.mcp.security.AccessLevel;

import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Set;

public class PluginConfig
{
    private final String bindHost;
    private final int bindPort;
    private final int maxSamplesPerEndpoint;
    private final int maxHistoryEntries;
    private final Set<String> redactedHeaders;

    public PluginConfig(String bindHost, int bindPort, int maxSamplesPerEndpoint, int maxHistoryEntries,
                        Set<String> redactedHeaders)
    {
        this.bindHost = bindHost;
        this.bindPort = bindPort;
        this.maxSamplesPerEndpoint = maxSamplesPerEndpoint;
        this.maxHistoryEntries = maxHistoryEntries;
        this.redactedHeaders = redactedHeaders;
    }

    public static PluginConfig defaults()
    {
        return new PluginConfig(
            "127.0.0.1",
            31337,
            5,
            10_000,
            new LinkedHashSet<>(Arrays.asList("authorization", "cookie", "set-cookie", "x-api-key"))
        );
    }

    public String getBindHost()
    {
        return bindHost;
    }

    public int getBindPort()
    {
        return bindPort;
    }

    public int getMaxSamplesPerEndpoint()
    {
        return maxSamplesPerEndpoint;
    }

    public int getMaxHistoryEntries()
    {
        return maxHistoryEntries;
    }

    public Set<String> getRedactedHeaders()
    {
        return redactedHeaders;
    }
}
