package com.gq.burp.mcp.burp;

import burp.api.montoya.scanner.audit.Audit;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public class ScanTaskRegistry
{
    private final Map<String, Audit> tasks = new ConcurrentHashMap<>();

    public void put(String taskId, Audit audit)
    {
        tasks.put(taskId, audit);
    }

    public Audit get(String taskId)
    {
        return tasks.get(taskId);
    }

    public Audit remove(String taskId)
    {
        return tasks.remove(taskId);
    }

    public int size()
    {
        return tasks.size();
    }
}
