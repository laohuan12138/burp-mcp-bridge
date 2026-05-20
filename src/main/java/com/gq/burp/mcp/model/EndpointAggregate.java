package com.gq.burp.mcp.model;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

public class EndpointAggregate
{
    private final EndpointFingerprint fingerprint;
    private final List<HistoryEntry> sampleRequests = new ArrayList<>();
    private final Set<String> seenHosts = new LinkedHashSet<>();
    private final Map<Integer, Integer> statusCodes = new LinkedHashMap<>();
    private final Map<String, ParamDescriptor> params = new LinkedHashMap<>();
    private ResponseDescriptor responseShape;
    private Instant firstSeen;
    private Instant lastSeen;
    private int count;

    public EndpointAggregate(EndpointFingerprint fingerprint)
    {
        this.fingerprint = fingerprint;
    }

    public EndpointFingerprint getFingerprint() { return fingerprint; }
    public List<HistoryEntry> getSampleRequests() { return sampleRequests; }
    public Set<String> getSeenHosts() { return seenHosts; }
    public Map<Integer, Integer> getStatusCodes() { return statusCodes; }
    public Map<String, ParamDescriptor> getParams() { return params; }
    public ResponseDescriptor getResponseShape() { return responseShape; }
    public void setResponseShape(ResponseDescriptor responseShape) { this.responseShape = responseShape; }
    public Instant getFirstSeen() { return firstSeen; }
    public void setFirstSeen(Instant firstSeen) { this.firstSeen = firstSeen; }
    public Instant getLastSeen() { return lastSeen; }
    public void setLastSeen(Instant lastSeen) { this.lastSeen = lastSeen; }
    public int getCount() { return count; }
    public void setCount(int count) { this.count = count; }
    public void incrementCount() { this.count++; }
}
