package com.gq.burp.mcp.util;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;

import java.io.IOException;
import java.io.InputStream;
import java.util.Map;

public final class Jsons
{
    public static final ObjectMapper MAPPER = new ObjectMapper().registerModule(new JavaTimeModule());

    private Jsons()
    {
    }

    public static Map<String, Object> readMap(InputStream body) throws IOException
    {
        return MAPPER.readValue(body, new TypeReference<Map<String, Object>>() {});
    }

    public static byte[] writeBytes(Object value) throws IOException
    {
        return MAPPER.writerWithDefaultPrettyPrinter().writeValueAsBytes(value);
    }
}

