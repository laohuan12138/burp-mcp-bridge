package com.gq.burp.mcp.ui;

import burp.api.montoya.ui.settings.SettingsPanel;
import com.gq.burp.mcp.config.PluginConfig;
import com.gq.burp.mcp.config.RuntimeSettings;
import com.gq.burp.mcp.security.AccessLevel;
import com.gq.burp.mcp.util.Jsons;

import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.Timer;
import javax.swing.SwingUtilities;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.Desktop;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Function;
import java.util.function.Supplier;

public class BurpMcpSuitePanel implements SettingsPanel
{
    private final PluginConfig pluginConfig;
    private final RuntimeSettings runtimeSettings;
    private final Supplier<Map<String, Object>> healthSupplier;
    private final Supplier<Map<String, Object>> statusSupplier;
    private final Function<String, Map<String, Object>> rebindBridgeFunction;
    private final Supplier<Map<String, Object>> rebuildIndexSupplier;
    private final Supplier<Map<String, Object>> clearIndexDatabaseSupplier;
    private final Function<String, Map<String, Object>> searchIndexDatabaseFunction;
    private final Supplier<List<Map<String, Object>>> callLogsSupplier;
    private final Runnable clearCallLogsAction;
    private final Supplier<List<Map<String, Object>>> eventsSupplier;
    private final JPanel root;
    private final JScrollPane rootScrollPane;
    private final JComboBox<AccessLevel> defaultAccessLevel;
    private final JCheckBox requireOperatorConfirm;
    private final JCheckBox requireActiveConfirm;
    private final JComboBox<String> bindHostBox;
    private final JComponent remoteClientAllowlistPanel;
    private final JTextArea remoteClientAllowlistArea;
    private final JTextArea allowedHostsArea;
    private final JCheckBox blockProductionScans;
    private final JTextArea productionPatternsArea;
    private final JTextField tokenField;
    private final JTextField httpTimeoutField;
    private final JTextField historyCacheTtlField;
    private final JTextField historyMaxEntriesField;
    private final JTextField replayRetryCountField;
    private final JTextField indexDbDirectoryField;
    private final JTextArea claudeConfigArea;
    private final JTextArea indexSearchResultsArea;
    private final JTextArea bridgeHealthArea;
    private final JTextArea recentErrorsArea;
    private final JTextArea mcpCallLogArea;
    private final JTextArea recentEventsArea;
    private final JLabel bridgeStateLabel;
    private final JLabel sessionStateLabel;
    private final JLabel lastMethodLabel;
    private final JLabel lastErrorLabel;
    private final JLabel errorCategoriesLabel;
    private final JLabel indexStateLabel;
    private final JLabel databaseStateLabel;
    private final JLabel statusLabel;
    private final Timer diagnosticsRefreshTimer;
    private static final Font MONOSPACED_FONT = new Font(Font.MONOSPACED, Font.PLAIN, 12);
    private static final DateTimeFormatter TIME_FORMATTER = DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss.SSS").withZone(ZoneId.systemDefault());

    public BurpMcpSuitePanel(
        PluginConfig pluginConfig,
        RuntimeSettings runtimeSettings,
        Supplier<Map<String, Object>> healthSupplier,
        Supplier<Map<String, Object>> statusSupplier,
        Function<String, Map<String, Object>> rebindBridgeFunction,
        Supplier<Map<String, Object>> rebuildIndexSupplier,
        Supplier<Map<String, Object>> clearIndexDatabaseSupplier,
        Function<String, Map<String, Object>> searchIndexDatabaseFunction,
        Supplier<List<Map<String, Object>>> callLogsSupplier,
        Runnable clearCallLogsAction,
        Supplier<List<Map<String, Object>>> eventsSupplier
    )
    {
        this.pluginConfig = pluginConfig;
        this.runtimeSettings = runtimeSettings;
        this.healthSupplier = healthSupplier;
        this.statusSupplier = statusSupplier;
        this.rebindBridgeFunction = rebindBridgeFunction;
        this.rebuildIndexSupplier = rebuildIndexSupplier;
        this.clearIndexDatabaseSupplier = clearIndexDatabaseSupplier;
        this.searchIndexDatabaseFunction = searchIndexDatabaseFunction;
        this.callLogsSupplier = callLogsSupplier;
        this.clearCallLogsAction = clearCallLogsAction;
        this.eventsSupplier = eventsSupplier;
        this.root = new JPanel(new BorderLayout(12, 12));
        this.rootScrollPane = new JScrollPane(
            JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED,
            JScrollPane.HORIZONTAL_SCROLLBAR_NEVER
        );

        JPanel content = new JPanel();
        content.setLayout(new BoxLayout(content, BoxLayout.Y_AXIS));
        content.setBorder(BorderFactory.createEmptyBorder(16, 16, 16, 16));

        content.add(sectionTitle("Bridge"));
        bindHostBox = new JComboBox<>(new String[] {PluginConfig.LOOPBACK_BIND_HOST, PluginConfig.ALL_INTERFACES_BIND_HOST});
        bindHostBox.setSelectedItem(PluginConfig.normalizeBindHost(runtimeSettings.getBindHost()));
        content.add(wrap("Bind host", bindHostBox));
        content.add(line("Bind port", String.valueOf(pluginConfig.getBindPort())));
        content.add(note(
            "Changing bind host now hot-reloads the MCP listener immediately. If you choose 0.0.0.0, the bridge becomes reachable from other machines on trusted networks that can reach this host."
        ));
        remoteClientAllowlistArea = new JTextArea(runtimeSettings.getRemoteClientAllowlist());
        configureTextArea(remoteClientAllowlistArea, 4, true);
        remoteClientAllowlistPanel = wrapArea(
            "Remote client allowlist for MCP bridge (IP, CIDR, comma or newline separated). In 0.0.0.0 mode, blank means only loopback is allowed.",
            remoteClientAllowlistArea
        );
        content.add(remoteClientAllowlistPanel);
        JPanel summaryPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 16, 0));
        bridgeStateLabel = new JLabel("Bridge: unknown");
        sessionStateLabel = new JLabel("Session: unknown");
        lastMethodLabel = new JLabel("Last method: -");
        lastErrorLabel = new JLabel("Last error: none");
        errorCategoriesLabel = new JLabel("Error categories: none");
        indexStateLabel = new JLabel("Index: unknown");
        databaseStateLabel = new JLabel("DB: unknown");
        summaryPanel.add(bridgeStateLabel);
        summaryPanel.add(sessionStateLabel);
        summaryPanel.add(lastMethodLabel);
        summaryPanel.add(lastErrorLabel);
        summaryPanel.add(errorCategoriesLabel);
        summaryPanel.add(indexStateLabel);
        summaryPanel.add(databaseStateLabel);
        summaryPanel.setAlignmentX(JComponent.LEFT_ALIGNMENT);
        content.add(summaryPanel);

        content.add(sectionTitle("Privilege"));
        defaultAccessLevel = new JComboBox<>(AccessLevel.values());
        defaultAccessLevel.setSelectedItem(runtimeSettings.getDefaultAccessLevel());
        content.add(wrap("Default access level", defaultAccessLevel));

        requireOperatorConfirm = new JCheckBox("Require confirm=true for operator actions");
        requireOperatorConfirm.setSelected(runtimeSettings.isRequireOperatorConfirm());
        content.add(requireOperatorConfirm);

        requireActiveConfirm = new JCheckBox("Require confirm=true for active security actions");
        requireActiveConfirm.setSelected(runtimeSettings.isRequireActiveConfirm());
        content.add(requireActiveConfirm);

        content.add(sectionTitle("Target Guardrails"));
        allowedHostsArea = new JTextArea(runtimeSettings.getAllowedHosts());
        configureTextArea(allowedHostsArea, 5, true);
        content.add(wrapArea("Allowed hosts for write/scan actions (comma or newline separated, empty = allow all)", allowedHostsArea));

        blockProductionScans = new JCheckBox("Block active scans against production-like hosts");
        blockProductionScans.setSelected(runtimeSettings.isBlockProductionScans());
        content.add(blockProductionScans);

        productionPatternsArea = new JTextArea(runtimeSettings.getProductionHostPatterns());
        configureTextArea(productionPatternsArea, 4, true);
        content.add(wrapArea("Production host patterns (comma or newline separated)", productionPatternsArea));

        content.add(sectionTitle("Reliability"));
        httpTimeoutField = new JTextField(String.valueOf(runtimeSettings.getHttpTimeoutMs()));
        content.add(wrap("HTTP timeout (ms)", httpTimeoutField));

        historyCacheTtlField = new JTextField(String.valueOf(runtimeSettings.getHistoryCacheTtlMs()));
        content.add(wrap("History cache TTL (ms)", historyCacheTtlField));

        historyMaxEntriesField = new JTextField(String.valueOf(runtimeSettings.getHistoryMaxEntries()));
        content.add(wrap("History max entries", historyMaxEntriesField));

        replayRetryCountField = new JTextField(String.valueOf(runtimeSettings.getReplayRetryCount()));
        content.add(wrap("Replay retry count", replayRetryCountField));

        content.add(sectionTitle("Index Database"));
        indexDbDirectoryField = new JTextField(runtimeSettings.getIndexDbDirectory());
        indexDbDirectoryField.setFont(MONOSPACED_FONT);
        content.add(wrap("Database directory override (optional, blank = extension jar directory)", indexDbDirectoryField));

        JTextField dbPathField = new JTextField("Loading...");
        dbPathField.setEditable(false);
        dbPathField.setFont(MONOSPACED_FONT);
        content.add(wrap("SQLite file (generated next to the Burp extension jar)", dbPathField));

        JTextField indexSearchField = new JTextField();
        content.add(wrap("Search related endpoints in the SQLite index", indexSearchField));

        JPanel indexButtons = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        JButton searchIndexButton = new JButton("Search DB");
        JButton clearIndexButton = new JButton("Clear DB");
        indexButtons.add(searchIndexButton);
        indexButtons.add(clearIndexButton);
        indexButtons.setAlignmentX(JComponent.LEFT_ALIGNMENT);
        content.add(indexButtons);

        indexSearchResultsArea = new JTextArea();
        configureTextArea(indexSearchResultsArea, 10, false);
        content.add(wrapArea("SQLite search results", indexSearchResultsArea));

        content.add(sectionTitle("Authentication"));
        tokenField = new JTextField(runtimeSettings.getAuthToken());
        tokenField.setMaximumSize(new Dimension(Integer.MAX_VALUE, 28));
        tokenField.setFont(MONOSPACED_FONT);
        content.add(wrap("X-Burp-MCP-Token / Authorization Bearer token", tokenField));

        JPanel tokenButtons = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        JButton copyTokenButton = new JButton("Copy Token");
        JButton rotateButton = new JButton("Rotate Token");
        JButton saveButton = new JButton("Save Settings");
        tokenButtons.add(copyTokenButton);
        tokenButtons.add(rotateButton);
        tokenButtons.add(saveButton);
        tokenButtons.setAlignmentX(JComponent.LEFT_ALIGNMENT);
        content.add(tokenButtons);

        content.add(sectionTitle("Claude Code Config"));
        claudeConfigArea = new JTextArea();
        claudeConfigArea.setEditable(false);
        claudeConfigArea.setLineWrap(false);
        claudeConfigArea.setRows(12);
        claudeConfigArea.setFont(MONOSPACED_FONT);
        content.add(wrapArea("Generated config snippet", claudeConfigArea));

        JPanel configButtons = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        JButton copyConfigButton = new JButton("Copy Config");
        JButton testBridgeButton = new JButton("Test MCP Connection");
        JButton openHealthButton = new JButton("Open Health URL");
        JButton rebuildIndexButton = new JButton("Rebuild Index");
        JButton refreshDiagnosticsButton = new JButton("Refresh Health");
        configButtons.add(copyConfigButton);
        configButtons.add(testBridgeButton);
        configButtons.add(openHealthButton);
        configButtons.add(rebuildIndexButton);
        configButtons.add(refreshDiagnosticsButton);
        configButtons.setAlignmentX(JComponent.LEFT_ALIGNMENT);
        content.add(configButtons);

        content.add(sectionTitle("Observability"));
        bridgeHealthArea = new JTextArea();
        configureTextArea(bridgeHealthArea, 10, false);
        content.add(wrapArea("Bridge health and runtime status", bridgeHealthArea));

        recentErrorsArea = new JTextArea();
        configureTextArea(recentErrorsArea, 6, false);
        content.add(wrapArea("Recent MCP errors", recentErrorsArea));

        JPanel callLogButtons = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        JButton clearCallLogsButton = new JButton("Clear MCP Logs");
        callLogButtons.add(clearCallLogsButton);
        callLogButtons.setAlignmentX(JComponent.LEFT_ALIGNMENT);
        content.add(callLogButtons);

        mcpCallLogArea = new JTextArea();
        configureTextArea(mcpCallLogArea, 10, false);
        content.add(wrapArea("Recent MCP call log", mcpCallLogArea));

        recentEventsArea = new JTextArea();
        configureTextArea(recentEventsArea, 8, false);
        content.add(wrapArea("Recent audit / bridge events", recentEventsArea));

        statusLabel = new JLabel("Settings loaded");
        statusLabel.setBorder(BorderFactory.createEmptyBorder(8, 0, 0, 0));
        content.add(statusLabel);

        root.add(content, BorderLayout.CENTER);
        rootScrollPane.setViewportView(root);
        rootScrollPane.getVerticalScrollBar().setUnitIncrement(24);
        rootScrollPane.setBorder(BorderFactory.createEmptyBorder());

        rotateButton.addActionListener(event ->
        {
            runtimeSettings.rotateAuthToken();
            tokenField.setText(runtimeSettings.getAuthToken());
            syncFromForm();
        });

        saveButton.addActionListener(event -> syncFromForm());
        copyTokenButton.addActionListener(event -> copyTokenToClipboard());
        copyConfigButton.addActionListener(event -> copyConfigToClipboard());
        testBridgeButton.addActionListener(event -> testBridgeConnection());
        openHealthButton.addActionListener(event -> openHealthUrl());
        rebuildIndexButton.addActionListener(event -> rebuildIndex());
        refreshDiagnosticsButton.addActionListener(event -> refreshDiagnostics());
        searchIndexButton.addActionListener(event -> searchIndexDatabase(indexSearchField.getText()));
        clearIndexButton.addActionListener(event -> clearIndexDatabase());
        clearCallLogsButton.addActionListener(event -> clearMcpCallLogs());
        bindHostBox.addActionListener(event -> applyBindHostChange());
        defaultAccessLevel.addActionListener(event -> syncFromForm());
        requireOperatorConfirm.addActionListener(event -> syncFromForm());
        requireActiveConfirm.addActionListener(event -> syncFromForm());
        blockProductionScans.addActionListener(event -> syncFromForm());
        tokenField.getDocument().addDocumentListener(new DocumentListener()
        {
            @Override
            public void insertUpdate(DocumentEvent e)
            {
                syncFromForm();
            }

            @Override
            public void removeUpdate(DocumentEvent e)
            {
                syncFromForm();
            }

            @Override
            public void changedUpdate(DocumentEvent e)
            {
                syncFromForm();
            }
        });
        remoteClientAllowlistArea.getDocument().addDocumentListener(new SyncingDocumentListener());
        allowedHostsArea.getDocument().addDocumentListener(new SyncingDocumentListener());
        productionPatternsArea.getDocument().addDocumentListener(new SyncingDocumentListener());
        httpTimeoutField.getDocument().addDocumentListener(new SyncingDocumentListener());
        historyCacheTtlField.getDocument().addDocumentListener(new SyncingDocumentListener());
        historyMaxEntriesField.getDocument().addDocumentListener(new SyncingDocumentListener());
        replayRetryCountField.getDocument().addDocumentListener(new SyncingDocumentListener());
        indexDbDirectoryField.getDocument().addDocumentListener(new SyncingDocumentListener());

        refreshClaudeConfig();
        refreshRemoteClientAllowlistVisibility();
        refreshDiagnostics();
        updateDatabasePath(dbPathField);

        diagnosticsRefreshTimer = new Timer(2000, event ->
        {
            if (rootScrollPane.isShowing())
            {
                refreshLiveLogsSafely();
            }
        });
        diagnosticsRefreshTimer.setRepeats(true);
        diagnosticsRefreshTimer.start();
    }

    @Override
    public JComponent uiComponent()
    {
        return rootScrollPane;
    }

    @Override
    public Set<String> keywords()
    {
        Set<String> keywords = new LinkedHashSet<>();
        keywords.add("burp");
        keywords.add("mcp");
        keywords.add("claude");
        keywords.add("permission");
        keywords.add("token");
        keywords.add("allowlist");
        keywords.add("production");
        keywords.add("scan");
        keywords.add("timeout");
        keywords.add("retry");
        keywords.add("cache");
        return keywords;
    }

    public JComponent suiteTabComponent()
    {
        return rootScrollPane;
    }

    private void syncFromForm()
    {
        runtimeSettings.setRemoteClientAllowlist(remoteClientAllowlistArea.getText());
        runtimeSettings.setDefaultAccessLevel((AccessLevel) defaultAccessLevel.getSelectedItem());
        runtimeSettings.setRequireOperatorConfirm(requireOperatorConfirm.isSelected());
        runtimeSettings.setRequireActiveConfirm(requireActiveConfirm.isSelected());
        runtimeSettings.setAllowedHosts(allowedHostsArea.getText());
        runtimeSettings.setBlockProductionScans(blockProductionScans.isSelected());
        runtimeSettings.setProductionHostPatterns(productionPatternsArea.getText());
        runtimeSettings.setHttpTimeoutMs(parseInteger(httpTimeoutField.getText(), runtimeSettings.getHttpTimeoutMs()));
        runtimeSettings.setHistoryCacheTtlMs(parseInteger(historyCacheTtlField.getText(), runtimeSettings.getHistoryCacheTtlMs()));
        runtimeSettings.setHistoryMaxEntries(parseInteger(historyMaxEntriesField.getText(), runtimeSettings.getHistoryMaxEntries()));
        runtimeSettings.setReplayRetryCount(parseInteger(replayRetryCountField.getText(), runtimeSettings.getReplayRetryCount()));
        runtimeSettings.setIndexDbDirectory(indexDbDirectoryField.getText());
        runtimeSettings.setAuthToken(tokenField.getText());
        refreshClaudeConfig();
        SwingUtilities.invokeLater(() -> statusLabel.setText(
            "Saved: bindHost=" + runtimeSettings.getBindHost()
                + " (active)"
                + ", default=" + runtimeSettings.getDefaultAccessLevel().name()
                + ", operatorConfirm=" + runtimeSettings.isRequireOperatorConfirm()
                + ", activeConfirm=" + runtimeSettings.isRequireActiveConfirm()
                + ", prodScanBlock=" + runtimeSettings.isBlockProductionScans()
                + ", remoteClientAllowlistConfigured=" + !runtimeSettings.getRemoteClientAllowlist().isBlank()
                + ", timeoutMs=" + runtimeSettings.getHttpTimeoutMs()
                + ", retries=" + runtimeSettings.getReplayRetryCount()
                + ", cacheTtlMs=" + runtimeSettings.getHistoryCacheTtlMs()
                + ", dbDirOverride=" + (runtimeSettings.getIndexDbDirectory().isBlank() ? "<jar-dir>" : runtimeSettings.getIndexDbDirectory())
        ));
    }

    private void applyBindHostChange()
    {
        String selectedHost = String.valueOf(bindHostBox.getSelectedItem());
        runtimeSettings.setBindHost(selectedHost);
        refreshRemoteClientAllowlistVisibility();
        refreshClaudeConfig();
        statusLabel.setText("Rebinding MCP bridge to " + selectedHost + "...");
        new Thread(() ->
        {
            try
            {
                Map<String, Object> result = rebindBridgeFunction.apply(selectedHost);
                SwingUtilities.invokeLater(() ->
                {
                    refreshDiagnostics();
                    statusLabel.setText("MCP bridge rebound to " + result.getOrDefault("bind", selectedHost + ":" + pluginConfig.getBindPort()));
                });
            }
            catch (Exception e)
            {
                SwingUtilities.invokeLater(() ->
                {
                    statusLabel.setText("Bind host change failed: " + e.getMessage());
                    refreshDiagnostics();
                });
            }
        }, "burp-mcp-rebind").start();
    }

    private void refreshClaudeConfig()
    {
        String token = runtimeSettings.getAuthToken();
        String url = "http://" + claudeConfigHost() + ":" + pluginConfig.getBindPort() + "/mcp";
        String config = "{\n"
            + "  \"mcpServers\": {\n"
            + "    \"burp-mcp\": {\n"
            + "      \"type\": \"http\",\n"
            + "      \"url\": \"" + url + "\",\n"
            + "      \"headers\": {\n"
            + "        \"X-Burp-MCP-Token\": \"" + token + "\"\n"
            + "      }\n"
            + "    }\n"
            + "  }\n"
            + "}";
        claudeConfigArea.setText(config);
        claudeConfigArea.setCaretPosition(0);
    }

    private void refreshDiagnostics()
    {
        Map<String, Object> diagnostics = buildDiagnosticsPayload();
        updateTextArea(bridgeHealthArea, serializeDiagnostics(diagnostics));
        updateTextArea(recentErrorsArea, serializeDiagnostics(extractRecentErrors(diagnostics)));
        updateTextArea(mcpCallLogArea, serializeDiagnostics(callLogsSupplier.get()));
        updateTextArea(recentEventsArea, serializeDiagnostics(eventsSupplier.get()));
        updateStatusSummary(diagnostics);
        updateDatabaseSummary(diagnostics);
    }

    private void refreshDiagnosticsSafely()
    {
        try
        {
            refreshDiagnostics();
        }
        catch (RuntimeException e)
        {
            statusLabel.setText("Diagnostics refresh failed: " + e.getMessage());
        }
    }

    private void refreshLiveLogsSafely()
    {
        try
        {
            Map<String, Object> diagnostics = buildDiagnosticsPayload();
            updateTextArea(recentErrorsArea, serializeDiagnostics(extractRecentErrors(diagnostics)));
            updateTextArea(mcpCallLogArea, serializeDiagnostics(callLogsSupplier.get()));
            updateTextArea(recentEventsArea, serializeDiagnostics(eventsSupplier.get()));
            updateStatusSummary(diagnostics);
            updateDatabaseSummary(diagnostics);
        }
        catch (RuntimeException e)
        {
            statusLabel.setText("Live log refresh failed: " + e.getMessage());
        }
    }

    private Map<String, Object> buildDiagnosticsPayload()
    {
        return Map.of(
            "health", healthSupplier.get(),
            "status", statusSupplier.get()
        );
    }

    private void copyConfigToClipboard()
    {
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(claudeConfigArea.getText()), null);
        statusLabel.setText("Claude config copied to clipboard");
    }

    private void copyTokenToClipboard()
    {
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(tokenField.getText()), null);
        statusLabel.setText("MCP token copied to clipboard");
    }

    private void testBridgeConnection()
    {
        statusLabel.setText("Testing MCP bridge...");
        new Thread(() ->
        {
            try
            {
                HttpClient client = HttpClient.newBuilder()
                    .connectTimeout(Duration.ofSeconds(3))
                    .build();
                HttpRequest request = HttpRequest.newBuilder()
                    .uri(URI.create("http://" + claudeConfigHost() + ":" + pluginConfig.getBindPort() + "/health"))
                    .timeout(Duration.ofSeconds(5))
                    .GET()
                    .build();
                HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
                SwingUtilities.invokeLater(() ->
                {
                    statusLabel.setText("MCP bridge reachable: HTTP " + response.statusCode());
                    refreshDiagnostics();
                });
            }
            catch (Exception e)
            {
                SwingUtilities.invokeLater(() ->
                {
                    statusLabel.setText("MCP bridge test failed: " + e.getMessage());
                    refreshDiagnostics();
                });
            }
        }, "burp-mcp-bridge-test").start();
    }

    private void openHealthUrl()
    {
        try
        {
            if (Desktop.isDesktopSupported())
            {
                Desktop.getDesktop().browse(URI.create("http://" + claudeConfigHost() + ":" + pluginConfig.getBindPort() + "/health"));
                statusLabel.setText("Opened /health in browser");
                return;
            }
            statusLabel.setText("Desktop browse is not supported on this host");
        }
        catch (Exception e)
        {
            statusLabel.setText("Open health URL failed: " + e.getMessage());
        }
    }

    private void rebuildIndex()
    {
        statusLabel.setText("Rebuilding endpoint index...");
        new Thread(() ->
        {
            try
            {
                Map<String, Object> result = rebuildIndexSupplier.get();
                SwingUtilities.invokeLater(() ->
                {
                    statusLabel.setText("Index rebuilt: endpoints=" + result.getOrDefault("endpointCount", "?"));
                    refreshDiagnostics();
                });
            }
            catch (Exception e)
            {
                SwingUtilities.invokeLater(() ->
                {
                    statusLabel.setText("Rebuild index failed: " + e.getMessage());
                    refreshDiagnostics();
                });
            }
        }, "burp-mcp-rebuild-index").start();
    }

    private void clearIndexDatabase()
    {
        int choice = JOptionPane.showConfirmDialog(
            rootScrollPane,
            "Clear the SQLite endpoint index database now?\nIt can be rebuilt from current Burp history later.",
            "Clear Endpoint Index Database",
            JOptionPane.YES_NO_OPTION,
            JOptionPane.WARNING_MESSAGE
        );
        if (choice != JOptionPane.YES_OPTION)
        {
            statusLabel.setText("Clear DB cancelled");
            return;
        }

        statusLabel.setText("Clearing SQLite endpoint index...");
        new Thread(() ->
        {
            try
            {
                Map<String, Object> result = clearIndexDatabaseSupplier.get();
                SwingUtilities.invokeLater(() ->
                {
                    statusLabel.setText("SQLite index cleared");
                    indexSearchResultsArea.setText(serializeDiagnostics(result));
                    indexSearchResultsArea.setCaretPosition(0);
                    refreshDiagnostics();
                });
            }
            catch (Exception e)
            {
                SwingUtilities.invokeLater(() ->
                {
                    statusLabel.setText("Clear DB failed: " + e.getMessage());
                    refreshDiagnostics();
                });
            }
        }, "burp-mcp-clear-index-db").start();
    }

    private void searchIndexDatabase(String query)
    {
        statusLabel.setText("Searching SQLite endpoint index...");
        new Thread(() ->
        {
            try
            {
                Map<String, Object> result = searchIndexDatabaseFunction.apply(query);
                SwingUtilities.invokeLater(() ->
                {
                    indexSearchResultsArea.setText(serializeDiagnostics(result));
                    indexSearchResultsArea.setCaretPosition(0);
                    Object items = result.get("items");
                    int count = items instanceof List ? ((List<?>) items).size() : 0;
                    statusLabel.setText("SQLite search returned " + count + " endpoints");
                    refreshDiagnostics();
                });
            }
            catch (Exception e)
            {
                SwingUtilities.invokeLater(() ->
                {
                    statusLabel.setText("Search DB failed: " + e.getMessage());
                    refreshDiagnostics();
                });
            }
        }, "burp-mcp-search-index-db").start();
    }

    private void clearMcpCallLogs()
    {
        clearCallLogsAction.run();
        mcpCallLogArea.setText("[]");
        statusLabel.setText("Cleared MCP call logs");
        refreshDiagnostics();
    }

    @SuppressWarnings("unchecked")
    private Object extractRecentErrors(Map<String, Object> diagnostics)
    {
        Object status = diagnostics.get("status");
        if (!(status instanceof Map))
        {
            return List.of();
        }
        return ((Map<String, Object>) status).getOrDefault("recentErrors", List.of());
    }

    @SuppressWarnings("unchecked")
    private void updateStatusSummary(Map<String, Object> diagnostics)
    {
        Map<String, Object> health = (Map<String, Object>) diagnostics.getOrDefault("health", Map.of());
        Map<String, Object> status = (Map<String, Object>) diagnostics.getOrDefault("status", Map.of());
        boolean ok = Boolean.TRUE.equals(health.get("ok"));
        boolean sessionActive = Boolean.TRUE.equals(status.get("sessionActive"));
        String lastMethod = String.valueOf(status.getOrDefault("lastMethod", "-"));
        String lastError = String.valueOf(status.getOrDefault("lastError", ""));
        String errorCategories = summarizeErrorCategories(status);
        String indexState = summarizeIndexState(status);

        bridgeStateLabel.setText("Bridge: " + (ok ? "healthy" : "degraded"));
        bridgeStateLabel.setForeground(ok ? new Color(0, 128, 0) : Color.RED);
        sessionStateLabel.setText("Session: " + (sessionActive ? "active" : "idle"));
        sessionStateLabel.setForeground(sessionActive ? new Color(0, 102, 204) : Color.DARK_GRAY);
        lastMethodLabel.setText("Last method: " + (lastMethod == null || lastMethod.isBlank() ? "-" : lastMethod));
        lastErrorLabel.setText("Last error: " + (lastError == null || lastError.isBlank() ? "none" : lastError));
        lastErrorLabel.setForeground(lastError == null || lastError.isBlank() ? Color.DARK_GRAY : Color.RED);
        errorCategoriesLabel.setText("Error categories: " + errorCategories);
        errorCategoriesLabel.setForeground("none".equals(errorCategories) ? Color.DARK_GRAY : new Color(180, 90, 0));
        indexStateLabel.setText("Index: " + indexState);
        indexStateLabel.setForeground(indexState.contains("error") ? Color.RED : new Color(0, 102, 204));
    }

    @SuppressWarnings("unchecked")
    private void updateDatabaseSummary(Map<String, Object> diagnostics)
    {
        Map<String, Object> status = (Map<String, Object>) diagnostics.getOrDefault("status", Map.of());
        Object database = status.get("database");
        if (!(database instanceof Map))
        {
            databaseStateLabel.setText("DB: unavailable");
            databaseStateLabel.setForeground(Color.RED);
            return;
        }

        Map<String, Object> databaseMap = (Map<String, Object>) database;
        Object rows = databaseMap.getOrDefault("rows", "?");
        Object sizeBytes = databaseMap.getOrDefault("sizeBytes", "?");
        String path = String.valueOf(databaseMap.getOrDefault("path", ""));
        databaseStateLabel.setText("DB: rows=" + rows + ", size=" + sizeBytes + "B");
        databaseStateLabel.setForeground(new Color(0, 102, 204));
        databaseStateLabel.setToolTipText(path);
    }

    @SuppressWarnings("unchecked")
    private void updateDatabasePath(JTextField dbPathField)
    {
        try
        {
            Map<String, Object> status = statusSupplier.get();
            Object database = status.get("database");
            if (database instanceof Map)
            {
                dbPathField.setText(String.valueOf(((Map<String, Object>) database).getOrDefault("path", "")));
                dbPathField.setCaretPosition(0);
                return;
            }
        }
        catch (RuntimeException ignored)
        {
        }
        dbPathField.setText("Unavailable");
    }

    @SuppressWarnings("unchecked")
    private String summarizeErrorCategories(Map<String, Object> status)
    {
        Object recentErrors = status.get("recentErrors");
        if (!(recentErrors instanceof List))
        {
            return "none";
        }

        Map<String, Integer> counts = new java.util.LinkedHashMap<>();
        for (Object item : (List<Object>) recentErrors)
        {
            if (!(item instanceof Map))
            {
                continue;
            }
            String category = String.valueOf(((Map<String, Object>) item).getOrDefault("category", "unknown"));
            counts.merge(category, 1, Integer::sum);
        }
        if (counts.isEmpty())
        {
            return "none";
        }

        StringBuilder builder = new StringBuilder();
        for (Map.Entry<String, Integer> entry : counts.entrySet())
        {
            if (builder.length() > 0)
            {
                builder.append(", ");
            }
            builder.append(entry.getKey()).append("=").append(entry.getValue());
        }
        return builder.toString();
    }

    @SuppressWarnings("unchecked")
    private String summarizeIndexState(Map<String, Object> status)
    {
        Object index = status.get("index");
        if (!(index instanceof Map))
        {
            return "unknown";
        }

        Map<String, Object> indexMap = (Map<String, Object>) index;
        boolean cached = Boolean.TRUE.equals(indexMap.get("cached"));
        Object endpointCount = indexMap.getOrDefault("endpointCount", "?");
        Object skipped = indexMap.getOrDefault("skippedRefreshCount", 0);
        Object changed = indexMap.getOrDefault("lastRefreshDetectedChange", false);
        String lastError = String.valueOf(indexMap.getOrDefault("lastError", ""));
        if (lastError != null && !lastError.isBlank())
        {
            return "error";
        }
        return (cached ? "cached" : "cold")
            + ", endpoints=" + endpointCount
            + ", changed=" + changed
            + ", skipped=" + skipped;
    }

    private String serializeDiagnostics(Object value)
    {
        try
        {
            return new String(Jsons.writeBytes(normalizeForDisplay(null, value)), StandardCharsets.UTF_8);
        }
        catch (IOException e)
        {
            return String.valueOf(value);
        }
    }

    @SuppressWarnings("unchecked")
    private Object normalizeForDisplay(String keyHint, Object value)
    {
        if (value instanceof Map<?, ?> map)
        {
            Map<String, Object> result = new java.util.LinkedHashMap<>();
            for (Map.Entry<?, ?> entry : map.entrySet())
            {
                String key = String.valueOf(entry.getKey());
                result.put(key, normalizeForDisplay(key, entry.getValue()));
            }
            return result;
        }
        if (value instanceof List<?> list)
        {
            List<Object> result = new java.util.ArrayList<>();
            for (Object item : list)
            {
                result.add(normalizeForDisplay(keyHint, item));
            }
            return result;
        }
        if (value instanceof Number number && isTimestampLike(keyHint))
        {
            try
            {
                return TIME_FORMATTER.format(Instant.ofEpochMilli(number.longValue()));
            }
            catch (RuntimeException ignored)
            {
                return value;
            }
        }
        return value;
    }

    private boolean isTimestampLike(String key)
    {
        if (key == null)
        {
            return false;
        }
        String normalized = key.toLowerCase(java.util.Locale.ROOT);
        return normalized.equals("timestamp")
            || normalized.endsWith("epochms")
            || normalized.endsWith("time")
            || normalized.endsWith("at");
    }

    private void updateTextArea(JTextArea area, String text)
    {
        if (text == null)
        {
            text = "";
        }
        if (!text.equals(area.getText()))
        {
            area.setText(text);
        }
    }

    private JComponent sectionTitle(String text)
    {
        JLabel label = new JLabel(text);
        label.setBorder(BorderFactory.createEmptyBorder(12, 0, 6, 0));
        label.setAlignmentX(JComponent.LEFT_ALIGNMENT);
        return label;
    }

    private JComponent line(String name, String value)
    {
        JPanel row = new JPanel(new BorderLayout(8, 0));
        row.setAlignmentX(JComponent.LEFT_ALIGNMENT);
        row.add(new JLabel(name + ":"), BorderLayout.WEST);
        JTextField field = new JTextField(value);
        field.setEditable(false);
        row.add(field, BorderLayout.CENTER);
        row.setMaximumSize(new Dimension(Integer.MAX_VALUE, 28));
        return row;
    }

    private JComponent note(String value)
    {
        JTextArea area = new JTextArea(value);
        area.setEditable(false);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setOpaque(false);
        area.setFont(area.getFont().deriveFont(Font.PLAIN, 12f));
        area.setForeground(new Color(110, 110, 110));
        area.setBorder(BorderFactory.createEmptyBorder(0, 0, 8, 0));
        area.setAlignmentX(JComponent.LEFT_ALIGNMENT);
        return area;
    }

    private JComponent wrap(String label, JComponent component)
    {
        JPanel row = new JPanel(new BorderLayout(8, 0));
        row.setAlignmentX(JComponent.LEFT_ALIGNMENT);
        row.add(new JLabel(label + ":"), BorderLayout.NORTH);
        row.add(component, BorderLayout.CENTER);
        row.setBorder(BorderFactory.createEmptyBorder(0, 0, 8, 0));
        component.setMaximumSize(new Dimension(Integer.MAX_VALUE, 28));
        return row;
    }

    private JComponent wrapArea(String label, JTextArea area)
    {
        JPanel row = new JPanel(new BorderLayout(8, 0));
        row.setAlignmentX(JComponent.LEFT_ALIGNMENT);
        row.add(new JLabel(label + ":"), BorderLayout.NORTH);
        JScrollPane scrollPane = new JScrollPane(
            area,
            JScrollPane.VERTICAL_SCROLLBAR_ALWAYS,
            JScrollPane.HORIZONTAL_SCROLLBAR_ALWAYS
        );
        int height = Math.max(72, (area.getRows() * 18) + 10);
        scrollPane.setPreferredSize(new Dimension(640, height));
        scrollPane.setMinimumSize(new Dimension(320, height));
        row.add(scrollPane, BorderLayout.CENTER);
        row.setBorder(BorderFactory.createEmptyBorder(0, 0, 8, 0));
        row.setMaximumSize(new Dimension(Integer.MAX_VALUE, height + 24));
        return row;
    }

    private void configureTextArea(JTextArea area, int rows, boolean editable)
    {
        area.setRows(rows);
        area.setEditable(editable);
        area.setLineWrap(false);
        area.setWrapStyleWord(false);
        area.setFont(MONOSPACED_FONT);
        area.setTabSize(2);
    }

    private int parseInteger(String value, int fallback)
    {
        try
        {
            return Integer.parseInt(value.trim());
        }
        catch (RuntimeException e)
        {
            return fallback;
        }
    }

    private void refreshRemoteClientAllowlistVisibility()
    {
        boolean visible = PluginConfig.ALL_INTERFACES_BIND_HOST.equals(String.valueOf(bindHostBox.getSelectedItem()));
        remoteClientAllowlistPanel.setVisible(visible);
        remoteClientAllowlistPanel.revalidate();
        remoteClientAllowlistPanel.repaint();
    }

    private String claudeConfigHost()
    {
        String bindHost = PluginConfig.normalizeBindHost(runtimeSettings.getBindHost());
        if (PluginConfig.ALL_INTERFACES_BIND_HOST.equals(bindHost))
        {
            return PluginConfig.LOOPBACK_BIND_HOST;
        }
        return bindHost;
    }

    private final class SyncingDocumentListener implements DocumentListener
    {
        @Override
        public void insertUpdate(DocumentEvent e)
        {
            syncFromForm();
        }

        @Override
        public void removeUpdate(DocumentEvent e)
        {
            syncFromForm();
        }

        @Override
        public void changedUpdate(DocumentEvent e)
        {
            syncFromForm();
        }
    }
}
