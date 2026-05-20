package com.gq.burp.mcp.core;

import com.gq.burp.mcp.model.EndpointAggregate;
import com.gq.burp.mcp.model.HistoryEntry;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Supplier;

public class EndpointIndexCache
{
    private final TrafficIntelligenceService trafficIntelligenceService;
    private final Supplier<List<HistoryEntry>> historySupplier;
    private final EndpointIndexStore indexStore;
    private volatile Map<String, EndpointAggregate> cachedEndpointMap = Map.of();
    private volatile List<HistoryEntry> cachedHistory = List.of();
    private volatile long lastRefreshEpochMs;
    private volatile long lastCheckEpochMs;
    private volatile String lastError = "";
    private volatile long refreshCount;
    private volatile long skippedRefreshCount;
    private volatile String lastHistorySignature = "";
    private volatile int lastHistorySize;
    private volatile String lastHistoryId = "";
    private volatile boolean lastRefreshDetectedChange = true;
    private volatile boolean manualClearPending;

    public EndpointIndexCache(
        TrafficIntelligenceService trafficIntelligenceService,
        Supplier<List<HistoryEntry>> historySupplier,
        EndpointIndexStore indexStore
    )
    {
        this.trafficIntelligenceService = trafficIntelligenceService;
        this.historySupplier = historySupplier;
        this.indexStore = indexStore;
        bootstrapFromStore();
    }

    public synchronized void refreshNow()
    {
        refreshWithHistory(historySupplier.get(), true);
    }

    public synchronized void refreshIfChanged(long maxAgeMs)
    {
        List<HistoryEntry> history = historySupplier.get();
        lastCheckEpochMs = System.currentTimeMillis();
        String signature = buildSignature(history);
        boolean stale = (!manualClearPending && cachedEndpointMap.isEmpty()) || System.currentTimeMillis() - lastRefreshEpochMs > maxAgeMs;
        boolean changed = !signature.equals(lastHistorySignature);
        if (!stale && changed && canRefreshIncrementally(history))
        {
            refreshIncrementally(history);
            return;
        }
        if (stale || changed)
        {
            refreshWithHistory(history, changed);
            return;
        }

        cachedHistory = List.copyOf(history);
        lastRefreshDetectedChange = false;
        skippedRefreshCount++;
    }

    private void bootstrapFromStore()
    {
        if (indexStore == null)
        {
            return;
        }
        EndpointIndexSnapshot snapshot = indexStore.loadSnapshot();
        cachedEndpointMap = snapshot.getEndpointMap();
        lastHistorySignature = snapshot.getHistorySignature();
        lastHistorySize = snapshot.getHistorySize();
        lastHistoryId = snapshot.getLastHistoryId() == null ? "" : snapshot.getLastHistoryId();
        if (!cachedEndpointMap.isEmpty())
        {
            lastRefreshEpochMs = System.currentTimeMillis();
            lastCheckEpochMs = lastRefreshEpochMs;
        }
    }

    private boolean canRefreshIncrementally(List<HistoryEntry> history)
    {
        if (manualClearPending || cachedEndpointMap.isEmpty() || lastHistorySize <= 0)
        {
            return false;
        }
        if (history.size() <= lastHistorySize)
        {
            return false;
        }
        if (lastHistorySize > history.size())
        {
            return false;
        }
        HistoryEntry boundary = history.get(lastHistorySize - 1);
        return boundary != null && Objects.equals(boundary.getId(), lastHistoryId);
    }

    private void refreshIncrementally(List<HistoryEntry> history)
    {
        try
        {
            List<HistoryEntry> newEntries = List.copyOf(history.subList(lastHistorySize, history.size()));
            Map<String, EndpointAggregate> delta = trafficIntelligenceService.aggregate(newEntries);
            Map<String, EndpointAggregate> updated = new LinkedHashMap<>(cachedEndpointMap);
            java.util.Set<String> changedKeys = trafficIntelligenceService.mergeAggregates(updated, delta);
            Map<String, EndpointAggregate> changedAggregates = new LinkedHashMap<>();
            for (String key : changedKeys)
            {
                EndpointAggregate aggregate = updated.get(key);
                if (aggregate != null)
                {
                    changedAggregates.put(key, aggregate);
                }
            }

            cachedEndpointMap = Collections.unmodifiableMap(updated);
            cachedHistory = List.copyOf(history);
            lastRefreshEpochMs = System.currentTimeMillis();
            lastCheckEpochMs = lastRefreshEpochMs;
            lastError = "";
            lastHistorySignature = buildSignature(history);
            lastHistorySize = history.size();
            lastHistoryId = history.isEmpty() ? "" : history.get(history.size() - 1).getId();
            lastRefreshDetectedChange = true;
            manualClearPending = false;
            refreshCount++;
            if (indexStore != null)
            {
                indexStore.upsertAggregates(changedAggregates, lastHistorySignature, lastHistorySize, lastHistoryId);
            }
        }
        catch (RuntimeException e)
        {
            lastError = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            throw e;
        }
    }

    private void refreshWithHistory(List<HistoryEntry> history, boolean changed)
    {
        try
        {
            cachedHistory = List.copyOf(history);
            cachedEndpointMap = Collections.unmodifiableMap(new LinkedHashMap<>(trafficIntelligenceService.aggregate(history)));
            lastRefreshEpochMs = System.currentTimeMillis();
            lastCheckEpochMs = lastRefreshEpochMs;
            lastError = "";
            lastHistorySignature = buildSignature(history);
            lastHistorySize = history.size();
            lastHistoryId = history.isEmpty() ? "" : history.get(history.size() - 1).getId();
            lastRefreshDetectedChange = changed;
            manualClearPending = false;
            refreshCount++;
            if (indexStore != null)
            {
                indexStore.replaceAll(cachedEndpointMap, lastHistorySignature, lastHistorySize, lastHistoryId);
            }
        }
        catch (RuntimeException e)
        {
            lastError = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            throw e;
        }
    }

    public Map<String, EndpointAggregate> endpointMap(List<HistoryEntry> fallbackHistory)
    {
        if (!cachedEndpointMap.isEmpty())
        {
            return cachedEndpointMap;
        }
        return trafficIntelligenceService.aggregate(fallbackHistory);
    }

    public List<HistoryEntry> historySnapshot(List<HistoryEntry> fallbackHistory)
    {
        if (!cachedHistory.isEmpty())
        {
            return cachedHistory;
        }
        return fallbackHistory;
    }

    public Map<String, Object> status()
    {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("cached", !cachedEndpointMap.isEmpty());
        payload.put("endpointCount", cachedEndpointMap.size());
        payload.put("historySize", cachedHistory.size());
        payload.put("lastRefreshEpochMs", lastRefreshEpochMs);
        payload.put("lastCheckEpochMs", lastCheckEpochMs);
        payload.put("lastError", lastError);
        payload.put("refreshCount", refreshCount);
        payload.put("skippedRefreshCount", skippedRefreshCount);
        payload.put("lastRefreshDetectedChange", lastRefreshDetectedChange);
        payload.put("historySignature", lastHistorySignature);
        payload.put("lastHistorySize", lastHistorySize);
        payload.put("lastHistoryId", lastHistoryId);
        payload.put("manualClearPending", manualClearPending);
        if (indexStore != null)
        {
            payload.put("database", indexStore.status());
        }
        return payload;
    }

    public synchronized Map<String, Object> clearPersistentIndex()
    {
        cachedEndpointMap = Map.of();
        cachedHistory = List.of();
        lastRefreshEpochMs = 0L;
        lastCheckEpochMs = System.currentTimeMillis();
        lastError = "";
        refreshCount = 0L;
        skippedRefreshCount = 0L;
        lastHistorySignature = buildSignature(historySupplier.get());
        lastHistorySize = 0;
        lastHistoryId = "";
        lastRefreshDetectedChange = true;
        manualClearPending = true;
        if (indexStore != null)
        {
            indexStore.clear();
        }
        return status();
    }

    public List<Map<String, Object>> searchPersistentIndex(String query, int limit)
    {
        if (indexStore == null)
        {
            return List.of();
        }
        return indexStore.search(query, limit);
    }

    private String buildSignature(List<HistoryEntry> history)
    {
        if (history.isEmpty())
        {
            return "empty";
        }
        HistoryEntry last = history.get(history.size() - 1);
        return history.size()
            + "|" + last.getMethod()
            + "|" + last.getUrl()
            + "|" + last.getStatusCode()
            + "|" + last.getSource();
    }
}
