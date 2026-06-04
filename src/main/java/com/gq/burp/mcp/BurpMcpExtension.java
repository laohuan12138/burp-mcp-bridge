package com.gq.burp.mcp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import com.gq.burp.mcp.ai.PassiveAiScanOrchestrator;
import com.gq.burp.mcp.bridge.McpHttpServer;
import com.gq.burp.mcp.burp.BurpFacade;
import com.gq.burp.mcp.config.PluginConfig;
import com.gq.burp.mcp.config.RuntimeSettings;
import com.gq.burp.mcp.core.TrafficIntelligenceService;
import com.gq.burp.mcp.security.AuditLogger;
import com.gq.burp.mcp.security.PolicyEngine;
import com.gq.burp.mcp.ui.BurpMcpAiScanPanel;
import com.gq.burp.mcp.ui.BurpMcpSuitePanel;
import com.gq.burp.mcp.ui.BurpMcpWorkspacePanel;
import com.gq.burp.mcp.util.Jsons;

import java.nio.file.Path;
import java.nio.file.Paths;

public class BurpMcpExtension implements BurpExtension
{
    private McpHttpServer server;
    private PassiveAiScanOrchestrator passiveAiScanOrchestrator;

    @Override
    public void initialize(MontoyaApi api)
    {
        api.extension().setName("Burp MCP Bridge");

        RuntimeSettings runtimeSettings = new RuntimeSettings(api.persistence().extensionData());
        PluginConfig config = PluginConfig.defaults(runtimeSettings.getBindHost());
        runtimeSettings.configureExternalStateDirectory(resolveStateDirectory(api.extension().filename(), runtimeSettings.getIndexDbDirectory()));
        PolicyEngine policyEngine = new PolicyEngine(config, runtimeSettings);
        AuditLogger auditLogger = new AuditLogger();
        BurpFacade burpFacade = new BurpFacade(api, auditLogger, runtimeSettings);
        TrafficIntelligenceService trafficIntelligenceService = new TrafficIntelligenceService(config, Jsons.MAPPER);
        server = new McpHttpServer(config, runtimeSettings, policyEngine, auditLogger, burpFacade, api.extension().filename());
        passiveAiScanOrchestrator = new PassiveAiScanOrchestrator(runtimeSettings, burpFacade, trafficIntelligenceService, auditLogger);
        BurpMcpSuitePanel panel = new BurpMcpSuitePanel(
            config,
            runtimeSettings,
            server::healthSnapshot,
            server::statusSnapshot,
            server::rebind,
            server::rebuildIndexNow,
            server::clearIndexDatabase,
            query -> server.searchIndexDatabase(query, 100),
            server::recentCallLogs,
            server::clearRecentCallLogs,
            auditLogger::recentEvents
        );
        BurpMcpAiScanPanel aiScanPanel = new BurpMcpAiScanPanel(
            runtimeSettings,
            passiveAiScanOrchestrator::statusSnapshot,
            passiveAiScanOrchestrator::recentTasksSnapshot,
            passiveAiScanOrchestrator::pendingApprovalsSnapshot,
            passiveAiScanOrchestrator::forceSweep,
            passiveAiScanOrchestrator::approveTask,
            passiveAiScanOrchestrator::rejectTask
        );
        BurpMcpWorkspacePanel workspacePanel = new BurpMcpWorkspacePanel(
            panel.suiteTabComponent(),
            aiScanPanel.uiComponent()
        );
        server.start();
        passiveAiScanOrchestrator.start();
        api.userInterface().registerSuiteTab("Burp MCP", workspacePanel.uiComponent());
        api.userInterface().applyThemeToComponent(workspacePanel.uiComponent());
        api.userInterface().applyThemeToComponent(panel.uiComponent());
        api.userInterface().applyThemeToComponent(aiScanPanel.uiComponent());

        api.extension().registerUnloadingHandler(() ->
        {
            if (server != null)
            {
                server.stop();
            }
            if (passiveAiScanOrchestrator != null)
            {
                passiveAiScanOrchestrator.stop();
            }
        });

        api.logging().logToOutput(
            "Burp MCP Bridge started on " + config.getBindHost() + ":" + config.getBindPort()
                + " with default access " + runtimeSettings.getDefaultAccessLevel().name()
        );
    }

    private Path resolveStateDirectory(String extensionFilename, String overrideDirectory)
    {
        if (overrideDirectory != null && !overrideDirectory.trim().isEmpty())
        {
            return Paths.get(overrideDirectory.trim()).toAbsolutePath().normalize();
        }
        if (extensionFilename != null && !extensionFilename.trim().isEmpty())
        {
            try
            {
                Path extensionPath = Paths.get(extensionFilename.trim()).toAbsolutePath().normalize();
                Path parent = extensionPath.getParent();
                if (parent != null)
                {
                    return parent;
                }
            }
            catch (Exception ignored)
            {
            }
        }
        return Paths.get(".").toAbsolutePath().normalize();
    }
}
