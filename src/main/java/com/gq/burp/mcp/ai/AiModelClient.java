package com.gq.burp.mcp.ai;

import com.fasterxml.jackson.databind.JsonNode;
import com.gq.burp.mcp.config.RuntimeSettings;
import com.gq.burp.mcp.util.Jsons;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class AiModelClient
{
    public record TokenUsage(long inputTokens, long outputTokens, long totalTokens, long cachedInputTokens)
    {
        public TokenUsage merge(TokenUsage other)
        {
            if (other == null)
            {
                return this;
            }
            return new TokenUsage(
                inputTokens + other.inputTokens,
                outputTokens + other.outputTokens,
                totalTokens + other.totalTokens,
                cachedInputTokens + other.cachedInputTokens
            );
        }

        public Map<String, Object> toMap()
        {
            Map<String, Object> payload = new LinkedHashMap<>();
            payload.put("inputTokens", inputTokens);
            payload.put("outputTokens", outputTokens);
            payload.put("totalTokens", totalTokens);
            payload.put("cachedInputTokens", cachedInputTokens);
            return payload;
        }
    }

    public record ModelConnectivityResult(boolean ok, String provider, String model, long durationMs, String summary, Map<String, Object> structured, TokenUsage usage)
    {
    }

    public record ModelInvocationResult(String rawText, Map<String, Object> structured, long durationMs, TokenUsage usage)
    {
    }

    public ModelInvocationResult analyze(RuntimeSettings settings, String prompt) throws IOException, InterruptedException
    {
        ModelInvocationResult first = analyzeOnce(settings, prompt);
        try
        {
            return new ModelInvocationResult(first.rawText(), parseStructuredJson(first.rawText()), first.durationMs(), first.usage());
        }
        catch (Exception firstFailure)
        {
            ModelInvocationResult retry = analyzeOnce(settings, strengthenPromptForJson(prompt));
            try
            {
                return new ModelInvocationResult(
                    retry.rawText(),
                    parseStructuredJson(retry.rawText()),
                    first.durationMs() + retry.durationMs(),
                    first.usage().merge(retry.usage())
                );
            }
            catch (Exception retryFailure)
            {
                ModelInvocationResult repaired = analyzeOnce(settings, buildJsonRepairPrompt(prompt, first.rawText()));
                try
                {
                    return new ModelInvocationResult(
                        repaired.rawText(),
                        parseStructuredJson(repaired.rawText()),
                        first.durationMs() + retry.durationMs() + repaired.durationMs(),
                        first.usage().merge(retry.usage()).merge(repaired.usage())
                    );
                }
                catch (Exception repairFailure)
                {
                    IllegalStateException enriched = new IllegalStateException(
                        "Model output did not contain valid JSON after retry/repair: "
                            + safeMessage(repairFailure)
                            + " | first="
                            + safeMessage(firstFailure)
                            + " | retry="
                            + safeMessage(retryFailure)
                    );
                    enriched.addSuppressed(firstFailure);
                    enriched.addSuppressed(retryFailure);
                    enriched.addSuppressed(repairFailure);
                    throw enriched;
                }
            }
        }
    }

    private ModelInvocationResult analyzeOnce(RuntimeSettings settings, String prompt) throws IOException, InterruptedException
    {
        HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofMillis(settings.getAiConnectTimeoutMs()))
            .build();
        long startedAt = System.currentTimeMillis();
        HttpRequest request = buildRequest(settings, prompt);
        HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
        long durationMs = System.currentTimeMillis() - startedAt;

        if (response.statusCode() < 200 || response.statusCode() >= 300)
        {
            throw new IllegalStateException("Model API returned HTTP " + response.statusCode() + ": " + response.body());
        }

        String rawText = extractText(settings.getAiProviderType(), response.body());
        TokenUsage usage = extractUsage(settings.getAiProviderType(), response.body());
        return new ModelInvocationResult(rawText, Map.of(), durationMs, usage);
    }

    public ModelConnectivityResult testConnection(RuntimeSettings settings) throws IOException, InterruptedException
    {
        String prompt = """
            Return JSON only with these fields:
            {
              "ok": true,
              "providerEcho": "<provider>",
              "message": "short connectivity confirmation"
            }
            """;
        ModelInvocationResult result = analyze(settings, prompt);
        return new ModelConnectivityResult(
            true,
            settings.getAiProviderType().name(),
            settings.getAiModel(),
            result.durationMs(),
            String.valueOf(result.structured().getOrDefault("message", "Model connectivity test succeeded")),
            result.structured(),
            result.usage()
        );
    }

    private HttpRequest buildRequest(RuntimeSettings settings, String prompt) throws IOException
    {
        String endpoint = buildEndpoint(settings);
        Map<String, Object> payload = settings.getAiProviderType() == AiProviderType.ANTHROPIC_COMPATIBLE
            ? anthropicPayload(settings, prompt)
            : openAiPayload(settings, prompt);

        HttpRequest.Builder builder = HttpRequest.newBuilder()
            .uri(URI.create(endpoint))
            .timeout(Duration.ofMillis(settings.getAiReadTimeoutMs()))
            .header("Content-Type", "application/json")
            .POST(HttpRequest.BodyPublishers.ofByteArray(Jsons.writeBytes(payload)));

        if (settings.getAiProviderType() == AiProviderType.ANTHROPIC_COMPATIBLE)
        {
            builder.header("x-api-key", settings.getAiApiKey());
            builder.header("anthropic-version", "2023-06-01");
        }
        else
        {
            builder.header("Authorization", "Bearer " + settings.getAiApiKey());
        }
        return builder.build();
    }

    private Map<String, Object> openAiPayload(RuntimeSettings settings, String prompt)
    {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("model", settings.getAiModel());
        payload.put("temperature", settings.getAiTemperature());
        payload.put("max_tokens", settings.getAiMaxTokens());
        payload.put("response_format", Map.of("type", "json_object"));
        payload.put("messages", List.of(
            Map.of("role", "system", "content", "You are a careful web security testing planner. Output JSON only."),
            Map.of("role", "user", "content", prompt)
        ));
        return payload;
    }

    private Map<String, Object> anthropicPayload(RuntimeSettings settings, String prompt)
    {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("model", settings.getAiModel());
        payload.put("temperature", settings.getAiTemperature());
        payload.put("max_tokens", settings.getAiMaxTokens());
        payload.put("system", "You are a careful web security testing planner. Output JSON only.");
        payload.put("messages", List.of(
            Map.of("role", "user", "content", List.of(Map.of("type", "text", "text", prompt)))
        ));
        return payload;
    }

    private String buildEndpoint(RuntimeSettings settings)
    {
        String baseUrl = settings.getAiBaseUrl().trim();
        if (baseUrl.endsWith("/v1/chat/completions") || baseUrl.endsWith("/v1/messages"))
        {
            return baseUrl;
        }
        String suffix = settings.getAiProviderType() == AiProviderType.ANTHROPIC_COMPATIBLE
            ? "/v1/messages"
            : "/v1/chat/completions";
        if (baseUrl.endsWith("/"))
        {
            return baseUrl.substring(0, baseUrl.length() - 1) + suffix;
        }
        return baseUrl + suffix;
    }

    private String extractText(AiProviderType providerType, String body) throws IOException
    {
        JsonNode root = Jsons.MAPPER.readTree(body);
        if (providerType == AiProviderType.ANTHROPIC_COMPATIBLE)
        {
            JsonNode content = root.path("content");
            if (content.isArray())
            {
                StringBuilder builder = new StringBuilder();
                for (JsonNode node : content)
                {
                    if ("text".equals(node.path("type").asText()))
                    {
                        builder.append(node.path("text").asText(""));
                    }
                }
                return builder.toString();
            }
            return root.toString();
        }

        JsonNode choices = root.path("choices");
        if (choices.isArray() && !choices.isEmpty())
        {
            JsonNode message = choices.get(0).path("message");
            if (message.has("content"))
            {
                return message.path("content").asText("");
            }
        }
        return root.toString();
    }

    private TokenUsage extractUsage(AiProviderType providerType, String body) throws IOException
    {
        JsonNode root = Jsons.MAPPER.readTree(body);
        JsonNode usage = root.path("usage");
        if (usage.isMissingNode() || usage.isNull())
        {
            return new TokenUsage(0L, 0L, 0L, 0L);
        }

        if (providerType == AiProviderType.ANTHROPIC_COMPATIBLE)
        {
            long input = usage.path("input_tokens").asLong(0L);
            long output = usage.path("output_tokens").asLong(0L);
            long total = input + output;
            long cachedInput = usage.path("cache_read_input_tokens").asLong(0L);
            return new TokenUsage(input, output, total, cachedInput);
        }

        long input = usage.path("prompt_tokens").asLong(0L);
        long output = usage.path("completion_tokens").asLong(0L);
        long total = usage.path("total_tokens").asLong(input + output);
        long cachedInput = usage.path("prompt_tokens_details").path("cached_tokens").asLong(
            usage.path("input_tokens_details").path("cached_tokens").asLong(0L)
        );
        return new TokenUsage(input, output, total, cachedInput);
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> parseStructuredJson(String text) throws IOException
    {
        String candidate = extractLikelyJson(text);
        if (candidate == null)
        {
            throw new IllegalStateException("Model output did not contain valid JSON");
        }
        Object parsed = Jsons.MAPPER.readValue(candidate, Object.class);
        if (!(parsed instanceof Map<?, ?> map))
        {
            throw new IllegalStateException("Model JSON output must be an object");
        }
        return (Map<String, Object>) map;
    }

    private String extractLikelyJson(String text)
    {
        if (text == null || text.isBlank())
        {
            return null;
        }
        String trimmed = text.trim();
        if (trimmed.startsWith("{") && trimmed.endsWith("}"))
        {
            return trimmed;
        }

        int start = trimmed.indexOf('{');
        int end = trimmed.lastIndexOf('}');
        if (start >= 0 && end > start)
        {
            return trimmed.substring(start, end + 1);
        }
        return null;
    }

    private String strengthenPromptForJson(String originalPrompt)
    {
        return """
            IMPORTANT:
            - Return exactly one valid JSON object.
            - Do not use markdown fences.
            - Do not add explanation before or after the JSON.
            - Ensure all arrays and objects are syntactically closed.

            Original task:
            %s
            """.formatted(originalPrompt);
    }

    private String buildJsonRepairPrompt(String originalPrompt, String rawOutput)
    {
        return """
            The previous model output was not valid JSON.
            Re-emit the intended answer as exactly one valid JSON object only.
            Do not use markdown fences. Do not add prose.
            Preserve the original intent and structure as much as possible.
            If some fields are missing, fill them with safe minimal defaults.

            Original task:
            %s

            Invalid output to repair:
            %s
            """.formatted(originalPrompt, rawOutput == null ? "" : rawOutput);
    }

    private String safeMessage(Exception exception)
    {
        if (exception == null || exception.getMessage() == null || exception.getMessage().isBlank())
        {
            return exception == null ? "unknown" : exception.getClass().getSimpleName();
        }
        return exception.getMessage();
    }
}
