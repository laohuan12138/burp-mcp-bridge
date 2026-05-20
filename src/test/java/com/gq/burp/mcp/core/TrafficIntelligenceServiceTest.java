package com.gq.burp.mcp.core;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.gq.burp.mcp.config.PluginConfig;
import com.gq.burp.mcp.model.HistoryEntry;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Arrays;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TrafficIntelligenceServiceTest
{
    private final TrafficIntelligenceService service = new TrafficIntelligenceService(PluginConfig.defaults(), new ObjectMapper());

    @Test
    void shouldFilterHistoryByHostAndMethod()
    {
        HistoryEntry first = new HistoryEntry(
            "1",
            Instant.parse("2026-05-19T00:00:00Z"),
            "example.com",
            "GET",
            "https://example.com/api/users/1?id=1",
            200,
            "GET /api/users/1?id=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}",
            "JSON",
            "proxy"
        );
        HistoryEntry second = new HistoryEntry(
            "2",
            Instant.parse("2026-05-19T00:01:00Z"),
            "example.com",
            "GET",
            "https://example.com/api/users/2?id=2&role=admin",
            200,
            "GET /api/users/2?id=2&role=admin HTTP/1.1\r\nHost: example.com\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}",
            "JSON",
            "proxy"
        );

        java.util.List<HistoryEntry> result = service.searchHistory(
            Arrays.asList(first, second),
            java.util.Collections.<String, Object>singletonMap("host", "example.com")
        );
        assertEquals(2, result.size());
        assertTrue(result.stream().allMatch(item -> "example.com".equals(item.getHost())));
    }

    @Test
    void shouldDetectBasicPassiveSignals()
    {
        HistoryEntry entry = new HistoryEntry(
            "3",
            Instant.parse("2026-05-19T00:02:00Z"),
            "example.com",
            "POST",
            "https://example.com/api/login",
            500,
            "POST /api/login HTTP/1.1\r\nHost: example.com\r\n\r\nusername=a",
            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\n\r\njava.lang.Exception: SQL syntax error",
            "TEXT",
            "proxy"
        );

        Map<String, Object> findings = service.passiveAnalyze(entry);
        assertEquals(Boolean.TRUE, findings.get("possibleSqlError"));
        assertEquals(Boolean.TRUE, findings.get("possibleDebugLeak"));
    }
}
