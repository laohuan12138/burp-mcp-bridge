package com.gq.burp.mcp.security;

import com.gq.burp.mcp.config.PluginConfig;
import com.gq.burp.mcp.config.RuntimeSettings;
import com.gq.burp.mcp.model.McpCallContext;

import java.net.URI;
import java.util.Locale;

public class PolicyEngine
{
    private final PluginConfig config;
    private final RuntimeSettings runtimeSettings;

    public PolicyEngine(PluginConfig config, RuntimeSettings runtimeSettings)
    {
        this.config = config;
        this.runtimeSettings = runtimeSettings;
    }

    public void checkToolAccess(McpCallContext context, String toolName, AccessLevel requiredLevel, boolean confirmRequired)
    {
        AccessLevel effective = context.getRequestedAccessLevel() == null
            ? runtimeSettings.getDefaultAccessLevel()
            : context.getRequestedAccessLevel();

        if (!effective.allows(requiredLevel))
        {
            throw new IllegalStateException(
                "Access denied for tool " + toolName
                    + ". Required level: " + requiredLevel
                    + ", effective level: " + effective
                    + ", requested level: " + context.getRequestedAccessLevel()
                    + ", panel default level: " + runtimeSettings.getDefaultAccessLevel()
            );
        }

        boolean requireConfirm = confirmRequired;
        if (requiredLevel == AccessLevel.OPERATOR && !runtimeSettings.isRequireOperatorConfirm())
        {
            requireConfirm = false;
        }
        if (requiredLevel == AccessLevel.ACTIVE_SECURITY && !runtimeSettings.isRequireActiveConfirm())
        {
            requireConfirm = false;
        }

        if (requireConfirm && !context.isConfirmed())
        {
            throw new IllegalStateException(
                "Tool " + toolName + " requires confirm=true. "
                    + "Either send confirm=true in the MCP arguments, or disable the confirm requirement in the Burp MCP panel."
            );
        }
    }

    public void checkTarget(String toolName, String targetUrl, AccessLevel requiredLevel, boolean scanAction)
    {
        if (targetUrl == null || targetUrl.trim().isEmpty())
        {
            return;
        }

        String host = URI.create(targetUrl).getHost();
        if (host == null || host.trim().isEmpty())
        {
            return;
        }

        if (requiredLevel.allows(AccessLevel.OPERATOR))
        {
            ensureAllowedHost(toolName, host);
        }

        if (scanAction && runtimeSettings.isBlockProductionScans() && isProductionHost(host))
        {
            throw new IllegalStateException("Blocked production scan for host: " + host);
        }
    }

    private void ensureAllowedHost(String toolName, String host)
    {
        String raw = runtimeSettings.getAllowedHosts();
        if (raw == null || raw.trim().isEmpty())
        {
            return;
        }

        String lowerHost = host.toLowerCase(Locale.ROOT);
        for (String token : raw.split("[,\\r\\n]+"))
        {
            String rule = token.trim().toLowerCase(Locale.ROOT);
            if (rule.isEmpty())
            {
                continue;
            }
            if (matchesHostRule(lowerHost, rule))
            {
                return;
            }
        }

        throw new IllegalStateException("Target host is not in allowlist for tool " + toolName + ": " + host);
    }

    private boolean isProductionHost(String host)
    {
        String lowerHost = host.toLowerCase(Locale.ROOT);
        String raw = runtimeSettings.getProductionHostPatterns();
        if (raw == null || raw.trim().isEmpty())
        {
            return false;
        }

        for (String token : raw.split("[,\\r\\n]+"))
        {
            String pattern = token.trim().toLowerCase(Locale.ROOT);
            if (pattern.isEmpty())
            {
                continue;
            }
            if (matchesHostRule(lowerHost, pattern) || lowerHost.contains(pattern))
            {
                return true;
            }
        }
        return false;
    }

    private boolean matchesHostRule(String host, String rule)
    {
        if (rule.startsWith("*."))
        {
            String suffix = rule.substring(1);
            return host.endsWith(suffix);
        }
        return host.equals(rule) || host.endsWith("." + rule);
    }
}
