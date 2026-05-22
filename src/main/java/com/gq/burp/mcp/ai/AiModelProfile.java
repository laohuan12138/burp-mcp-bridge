package com.gq.burp.mcp.ai;

public class AiModelProfile
{
    private String id;
    private String name;
    private AiProviderType providerType;
    private String baseUrl;
    private String apiKey;
    private String model;
    private double temperature;
    private int maxTokens;
    private int connectTimeoutMs;
    private int readTimeoutMs;

    public AiModelProfile()
    {
    }

    public AiModelProfile(
        String id,
        String name,
        AiProviderType providerType,
        String baseUrl,
        String apiKey,
        String model,
        double temperature,
        int maxTokens,
        int connectTimeoutMs,
        int readTimeoutMs
    )
    {
        this.id = id;
        this.name = name;
        this.providerType = providerType;
        this.baseUrl = baseUrl;
        this.apiKey = apiKey;
        this.model = model;
        this.temperature = temperature;
        this.maxTokens = maxTokens;
        this.connectTimeoutMs = connectTimeoutMs;
        this.readTimeoutMs = readTimeoutMs;
    }

    public String getId()
    {
        return id;
    }

    public void setId(String id)
    {
        this.id = id;
    }

    public String getName()
    {
        return name;
    }

    public void setName(String name)
    {
        this.name = name;
    }

    public AiProviderType getProviderType()
    {
        return providerType;
    }

    public void setProviderType(AiProviderType providerType)
    {
        this.providerType = providerType;
    }

    public String getBaseUrl()
    {
        return baseUrl;
    }

    public void setBaseUrl(String baseUrl)
    {
        this.baseUrl = baseUrl;
    }

    public String getApiKey()
    {
        return apiKey;
    }

    public void setApiKey(String apiKey)
    {
        this.apiKey = apiKey;
    }

    public String getModel()
    {
        return model;
    }

    public void setModel(String model)
    {
        this.model = model;
    }

    public double getTemperature()
    {
        return temperature;
    }

    public void setTemperature(double temperature)
    {
        this.temperature = temperature;
    }

    public int getMaxTokens()
    {
        return maxTokens;
    }

    public void setMaxTokens(int maxTokens)
    {
        this.maxTokens = maxTokens;
    }

    public int getConnectTimeoutMs()
    {
        return connectTimeoutMs;
    }

    public void setConnectTimeoutMs(int connectTimeoutMs)
    {
        this.connectTimeoutMs = connectTimeoutMs;
    }

    public int getReadTimeoutMs()
    {
        return readTimeoutMs;
    }

    public void setReadTimeoutMs(int readTimeoutMs)
    {
        this.readTimeoutMs = readTimeoutMs;
    }
}
