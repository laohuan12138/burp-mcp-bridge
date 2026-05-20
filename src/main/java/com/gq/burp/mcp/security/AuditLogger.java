package com.gq.burp.mcp.security;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

public class AuditLogger
{
    private final List<Map<String, Object>> events = new CopyOnWriteArrayList<>();

    public void log(String toolName, String action, String target, boolean allowed)
    {
        Map<String, Object> event = Map.of(
            "timestamp", Instant.now().toString(),
            "tool", toolName,
            "action", action,
            "target", target == null ? "" : target,
            "allowed", allowed
        );
        events.add(event);
    }

    public List<Map<String, Object>> recentEvents()
    {
        return Collections.unmodifiableList(new ArrayList<>(events));
    }
}

