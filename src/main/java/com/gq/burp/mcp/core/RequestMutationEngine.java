package com.gq.burp.mcp.core;

import burp.api.montoya.http.message.params.HttpParameter;
import burp.api.montoya.http.message.params.HttpParameterType;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.List;
import java.util.Map;

public class RequestMutationEngine
{
    public HttpRequest mutate(HttpRequest baseRequest, List<Map<String, Object>> mutations)
    {
        HttpRequest current = baseRequest;
        if (mutations == null)
        {
            return current;
        }

        for (Map<String, Object> mutation : mutations)
        {
            String op = String.valueOf(mutation.getOrDefault("op", "set-header"));
            if ("set-header".equals(op))
            {
                current = current.withHeader(String.valueOf(mutation.get("name")), String.valueOf(mutation.get("value")));
            }
            else if ("set-parameter".equals(op))
            {
                HttpParameterType type = HttpParameterType.valueOf(String.valueOf(mutation.getOrDefault("type", "URL")));
                HttpParameter parameter = HttpParameter.parameter(String.valueOf(mutation.get("name")), String.valueOf(mutation.get("value")), type);
                current = current.withParameter(parameter);
            }
            else if ("set-body".equals(op))
            {
                current = current.withBody(String.valueOf(mutation.getOrDefault("value", "")));
            }
            else if ("set-method".equals(op))
            {
                current = current.withMethod(String.valueOf(mutation.get("value")));
            }
        }
        return current;
    }
}

