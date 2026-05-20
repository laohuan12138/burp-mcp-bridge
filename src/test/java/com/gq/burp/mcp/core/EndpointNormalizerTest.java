package com.gq.burp.mcp.core;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class EndpointNormalizerTest
{
    private final EndpointNormalizer normalizer = new EndpointNormalizer(new ObjectMapper());

    @Test
    void shouldNormalizeNumericAndUuidPathSegments()
    {
        String normalized = normalizer.normalizePath("https://api.example.com/api/users/123/orders/550e8400-e29b-41d4-a716-446655440000");
        assertEquals("/api/users/{int}/orders/{uuid}", normalized);
    }

    @Test
    void shouldNormalizeTokenAndTimestampSegments()
    {
        String normalized = normalizer.normalizePath("https://api.example.com/session/1716112222333/eyJhbGciOiJIUzI1NiJ9.abc1234567890");
        assertEquals("/session/{ts}/{token}", normalized);
    }
}
