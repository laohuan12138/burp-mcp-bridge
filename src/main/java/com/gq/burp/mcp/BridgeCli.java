package com.gq.burp.mcp;

import com.gq.burp.mcp.bridge.McpHttpServer;
import com.gq.burp.mcp.config.PluginConfig;
import com.gq.burp.mcp.config.RuntimeSettings;
import burp.api.montoya.persistence.PersistedObject;
import com.gq.burp.mcp.security.AuditLogger;
import com.gq.burp.mcp.security.PolicyEngine;

/**
 * Local development entry point for the MCP bridge without loading Burp.
 */
public final class BridgeCli
{
    private BridgeCli()
    {
    }

    public static void main(String[] args) throws Exception
    {
        PluginConfig config = PluginConfig.defaults();
        RuntimeSettings runtimeSettings = new RuntimeSettings(PersistedObject.persistedObject());
        PolicyEngine policyEngine = new PolicyEngine(config, runtimeSettings);
        AuditLogger auditLogger = new AuditLogger();

        McpHttpServer server = new McpHttpServer(config, runtimeSettings, policyEngine, auditLogger, null, "");
        server.start();

        Runtime.getRuntime().addShutdownHook(new Thread(server::stop));
        Thread.currentThread().join();
    }
}
