package com.gq.burp.mcp.core;

import com.gq.burp.mcp.model.EndpointAggregate;

import java.util.Map;

public class EndpointIndexSnapshot
{
    private final Map<String, EndpointAggregate> endpointMap;
    private final String historySignature;
    private final int historySize;
    private final String lastHistoryId;

    public EndpointIndexSnapshot(
        Map<String, EndpointAggregate> endpointMap,
        String historySignature,
        int historySize,
        String lastHistoryId
    )
    {
        this.endpointMap = endpointMap;
        this.historySignature = historySignature;
        this.historySize = historySize;
        this.lastHistoryId = lastHistoryId;
    }

    public Map<String, EndpointAggregate> getEndpointMap()
    {
        return endpointMap;
    }

    public String getHistorySignature()
    {
        return historySignature;
    }

    public int getHistorySize()
    {
        return historySize;
    }

    public String getLastHistoryId()
    {
        return lastHistoryId;
    }
}
