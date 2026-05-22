package com.gq.burp.mcp.ui;

import com.gq.burp.mcp.ai.AiModelClient;
import com.gq.burp.mcp.ai.AiModelProfile;
import com.gq.burp.mcp.ai.AiProviderType;
import com.gq.burp.mcp.ai.PassiveAiAutomationPolicy;
import com.gq.burp.mcp.config.RuntimeSettings;
import com.gq.burp.mcp.util.Jsons;

import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.DefaultTableModel;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridLayout;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.function.Supplier;

public class BurpMcpAiScanPanel
{
    private static final String CURRENT_PROFILE_ID = "__current__";
    private static final Font MONOSPACED_FONT = new Font(Font.MONOSPACED, Font.PLAIN, 12);

    private final RuntimeSettings runtimeSettings;
    private final Supplier<Map<String, Object>> statusSupplier;
    private final Supplier<List<Map<String, Object>>> recentTasksSupplier;
    private final Supplier<List<Map<String, Object>>> pendingApprovalsSupplier;
    private final Supplier<Map<String, Object>> forceSweepSupplier;
    private final Function<String, Map<String, Object>> approveTaskFunction;
    private final Function<String, Map<String, Object>> rejectTaskFunction;
    private final AiModelClient modelClient = new AiModelClient();
    private final JPanel root;
    private final JScrollPane scrollPane;
    private final JCheckBox enablePassiveAiScanning;
    private final JComboBox<ProfileOption> profileSelector;
    private final JTextField profileNameField;
    private final JComboBox<AiProviderType> providerType;
    private final JTextField baseUrlField;
    private final JTextField apiKeyField;
    private final JTextField modelField;
    private final JTextField temperatureField;
    private final JTextField maxTokensField;
    private final JTextField connectTimeoutField;
    private final JTextField readTimeoutField;
    private final JComboBox<PassiveAiAutomationPolicy> automationPolicy;
    private final JTextField maxConcurrencyField;
    private final JTextField perHostConcurrencyField;
    private final JTextField dedupeWindowField;
    private final JTextField rescanIntervalField;
    private final JTextField maxAnalysesField;
    private final JCheckBox rigorousMode;
    private final JCheckBox syncIssues;
    private final JCheckBox requireApproval;
    private final JCheckBox keepRawReasoning;
    private final JLabel modelStatusValueLabel;
    private final JLabel modelProviderValueLabel;
    private final JLabel modelNameValueLabel;
    private final JLabel modelLatencyValueLabel;
    private final JLabel tokenTotalValueLabel;
    private final JLabel tokenInputValueLabel;
    private final JLabel tokenOutputValueLabel;
    private final JLabel tokenCachedValueLabel;
    private final JTable dailyTokenUsageTable;
    private final JTable dailyProfileTokenUsageTable;
    private final DefaultTableModel dailyTokenUsageModel;
    private final DefaultTableModel dailyProfileTokenUsageModel;
    private final JTextArea modelTestArea;
    private final JTextArea statusArea;
    private final JTextArea recentTasksArea;
    private final JTextArea pendingArea;
    private final JComboBox<String> riskFilter;
    private final JComboBox<String> verificationFilter;
    private final JTextField taskIdField;
    private final JLabel statusLabel;
    private final Timer refreshTimer;
    private volatile boolean applyingProfile;
    private volatile boolean modelTestInFlight;
    private volatile long lastConfigChangedAt;
    private volatile long lastAutoModelTestAt;
    private volatile String lastModelTestFingerprint = "";

    public BurpMcpAiScanPanel(
        RuntimeSettings runtimeSettings,
        Supplier<Map<String, Object>> statusSupplier,
        Supplier<List<Map<String, Object>>> recentTasksSupplier,
        Supplier<List<Map<String, Object>>> pendingApprovalsSupplier,
        Supplier<Map<String, Object>> forceSweepSupplier,
        Function<String, Map<String, Object>> approveTaskFunction,
        Function<String, Map<String, Object>> rejectTaskFunction
    )
    {
        this.runtimeSettings = runtimeSettings;
        this.statusSupplier = statusSupplier;
        this.recentTasksSupplier = recentTasksSupplier;
        this.pendingApprovalsSupplier = pendingApprovalsSupplier;
        this.forceSweepSupplier = forceSweepSupplier;
        this.approveTaskFunction = approveTaskFunction;
        this.rejectTaskFunction = rejectTaskFunction;
        this.root = new JPanel(new BorderLayout(12, 12));
        this.scrollPane = new JScrollPane(JScrollPane.VERTICAL_SCROLLBAR_AS_NEEDED, JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);

        JPanel content = new JPanel();
        content.setLayout(new BoxLayout(content, BoxLayout.Y_AXIS));
        content.setBorder(BorderFactory.createEmptyBorder(16, 16, 16, 16));

        content.add(sectionTitle("Passive AI Scan"));
        enablePassiveAiScanning = new JCheckBox("Enable passive AI scanning");
        enablePassiveAiScanning.setSelected(runtimeSettings.isPassiveAiScanningEnabled());
        content.add(enablePassiveAiScanning);

        content.add(sectionTitle("Model Profiles"));
        profileSelector = new JComboBox<>();
        content.add(wrap("Saved models", profileSelector));

        profileNameField = new JTextField();
        content.add(wrap("Profile name", profileNameField));

        JPanel profileButtons = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        JButton saveProfileButton = new JButton("Save / Update Profile");
        JButton deleteProfileButton = new JButton("Delete Profile");
        JButton testModelButton = new JButton("Test Model");
        profileButtons.add(saveProfileButton);
        profileButtons.add(deleteProfileButton);
        profileButtons.add(testModelButton);
        profileButtons.setAlignmentX(JComponent.LEFT_ALIGNMENT);
        content.add(profileButtons);

        content.add(sectionTitle("Model"));
        providerType = new JComboBox<>(AiProviderType.values());
        providerType.setSelectedItem(runtimeSettings.getAiProviderType());
        content.add(wrap("Provider type", providerType));

        baseUrlField = new JTextField(runtimeSettings.getAiBaseUrl());
        baseUrlField.setFont(MONOSPACED_FONT);
        content.add(wrap("Base URL", baseUrlField));

        apiKeyField = new JTextField(runtimeSettings.getAiApiKey());
        apiKeyField.setFont(MONOSPACED_FONT);
        content.add(wrap("API Key", apiKeyField));

        modelField = new JTextField(runtimeSettings.getAiModel());
        content.add(wrap("Model", modelField));

        temperatureField = new JTextField(String.valueOf(runtimeSettings.getAiTemperature()));
        content.add(wrap("Temperature", temperatureField));

        maxTokensField = new JTextField(String.valueOf(runtimeSettings.getAiMaxTokens()));
        content.add(wrap("Max tokens", maxTokensField));

        connectTimeoutField = new JTextField(String.valueOf(runtimeSettings.getAiConnectTimeoutMs()));
        content.add(wrap("Connect timeout (ms)", connectTimeoutField));

        readTimeoutField = new JTextField(String.valueOf(runtimeSettings.getAiReadTimeoutMs()));
        content.add(wrap("Read timeout (ms)", readTimeoutField));

        content.add(sectionTitle("Automation"));
        automationPolicy = new JComboBox<>(PassiveAiAutomationPolicy.values());
        automationPolicy.setSelectedItem(runtimeSettings.getPassiveAiAutomationPolicy());
        content.add(wrap("Automation policy", automationPolicy));

        maxConcurrencyField = new JTextField(String.valueOf(runtimeSettings.getPassiveAiMaxConcurrency()));
        content.add(wrap("Max concurrency", maxConcurrencyField));

        perHostConcurrencyField = new JTextField(String.valueOf(runtimeSettings.getPassiveAiPerHostConcurrency()));
        content.add(wrap("Per-host concurrency", perHostConcurrencyField));

        dedupeWindowField = new JTextField(String.valueOf(runtimeSettings.getPassiveAiDedupeWindowSec()));
        content.add(wrap("Dedupe window (sec)", dedupeWindowField));

        rescanIntervalField = new JTextField(String.valueOf(runtimeSettings.getPassiveAiRescanIntervalMin()));
        content.add(wrap("Rescan interval (min)", rescanIntervalField));

        maxAnalysesField = new JTextField(String.valueOf(runtimeSettings.getPassiveAiMaxAnalysesPerEndpoint()));
        content.add(wrap("Max analyses per endpoint", maxAnalysesField));

        rigorousMode = new JCheckBox("Rigorous mode (verify with Burp requests before reporting findings)");
        rigorousMode.setSelected(runtimeSettings.isPassiveAiRigorousMode());
        content.add(rigorousMode);

        syncIssues = new JCheckBox("Sync high-value findings to Burp issues");
        syncIssues.setSelected(runtimeSettings.isPassiveAiSyncIssues());
        content.add(syncIssues);

        requireApproval = new JCheckBox("Require approval for high-risk actions");
        requireApproval.setSelected(runtimeSettings.isPassiveAiRequireApproval());
        content.add(requireApproval);

        keepRawReasoning = new JCheckBox("Keep AI raw reasoning");
        keepRawReasoning.setSelected(runtimeSettings.isPassiveAiKeepRawReasoning());
        content.add(keepRawReasoning);

        JPanel actionButtons = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        JButton saveButton = new JButton("Save Settings");
        JButton sweepButton = new JButton("Run Sweep Now");
        actionButtons.add(saveButton);
        actionButtons.add(sweepButton);
        actionButtons.setAlignmentX(JComponent.LEFT_ALIGNMENT);
        content.add(actionButtons);

        content.add(sectionTitle("Runtime"));
        JPanel runtimeSummaryPanel = new JPanel(new GridLayout(1, 2, 12, 0));
        runtimeSummaryPanel.setAlignmentX(JComponent.LEFT_ALIGNMENT);
        runtimeSummaryPanel.setMaximumSize(new Dimension(Integer.MAX_VALUE, 110));

        JPanel modelSummaryPanel = new JPanel(new GridLayout(2, 2, 8, 6));
        modelSummaryPanel.setBorder(BorderFactory.createTitledBorder("Model connectivity"));
        modelStatusValueLabel = metricValue("Not checked");
        modelProviderValueLabel = metricValue("-");
        modelNameValueLabel = metricValue("-");
        modelLatencyValueLabel = metricValue("-");
        modelSummaryPanel.add(metricCell("Status", modelStatusValueLabel));
        modelSummaryPanel.add(metricCell("Provider", modelProviderValueLabel));
        modelSummaryPanel.add(metricCell("Model", modelNameValueLabel));
        modelSummaryPanel.add(metricCell("Latency", modelLatencyValueLabel));

        JPanel tokenSummaryPanel = new JPanel(new GridLayout(2, 2, 8, 6));
        tokenSummaryPanel.setBorder(BorderFactory.createTitledBorder("Session token usage"));
        tokenTotalValueLabel = metricValue("0");
        tokenInputValueLabel = metricValue("0");
        tokenOutputValueLabel = metricValue("0");
        tokenCachedValueLabel = metricValue("0");
        tokenSummaryPanel.add(metricCell("Total", tokenTotalValueLabel));
        tokenSummaryPanel.add(metricCell("Input", tokenInputValueLabel));
        tokenSummaryPanel.add(metricCell("Output", tokenOutputValueLabel));
        tokenSummaryPanel.add(metricCell("Cached hit", tokenCachedValueLabel));

        runtimeSummaryPanel.add(modelSummaryPanel);
        runtimeSummaryPanel.add(tokenSummaryPanel);
        content.add(runtimeSummaryPanel);

        dailyTokenUsageModel = new DefaultTableModel(new Object[]{"Day", "Input", "Output", "Total", "Cached"}, 0)
        {
            @Override
            public boolean isCellEditable(int row, int column)
            {
                return false;
            }
        };
        dailyTokenUsageTable = createTable(dailyTokenUsageModel);
        content.add(wrapTable("Daily token usage", dailyTokenUsageTable, 120));

        dailyProfileTokenUsageModel = new DefaultTableModel(new Object[]{"Day", "Profile", "Input", "Output", "Total", "Cached"}, 0)
        {
            @Override
            public boolean isCellEditable(int row, int column)
            {
                return false;
            }
        };
        dailyProfileTokenUsageTable = createTable(dailyProfileTokenUsageModel);
        content.add(wrapTable("Daily token usage by profile", dailyProfileTokenUsageTable, 160));

        modelTestArea = new JTextArea();
        configureTextArea(modelTestArea, 8);
        content.add(wrapArea("Model test details", modelTestArea));

        statusArea = new JTextArea();
        configureTextArea(statusArea, 10);
        content.add(wrapArea("Engine status", statusArea));

        recentTasksArea = new JTextArea();
        configureTextArea(recentTasksArea, 12);
        JPanel taskFilters = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        riskFilter = new JComboBox<>(new String[]{"All risks"});
        verificationFilter = new JComboBox<>(new String[]{"All verification", "Verified only", "Unverified only", "OOB pending"});
        riskFilter.addActionListener(event -> refresh());
        verificationFilter.addActionListener(event -> refresh());
        taskFilters.add(new JLabel("Risk filter:"));
        taskFilters.add(riskFilter);
        taskFilters.add(new JLabel("Verification:"));
        taskFilters.add(verificationFilter);
        taskFilters.setAlignmentX(JComponent.LEFT_ALIGNMENT);
        content.add(taskFilters);
        content.add(wrapArea("Recent tasks", recentTasksArea));

        pendingArea = new JTextArea();
        configureTextArea(pendingArea, 10);
        content.add(wrapArea("Pending approvals", pendingArea));

        taskIdField = new JTextField();
        content.add(wrap("Task ID for approve/reject", taskIdField));

        JPanel approvalButtons = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        JButton approveButton = new JButton("Approve Task");
        JButton rejectButton = new JButton("Reject Task");
        approvalButtons.add(approveButton);
        approvalButtons.add(rejectButton);
        approvalButtons.setAlignmentX(JComponent.LEFT_ALIGNMENT);
        content.add(approvalButtons);

        statusLabel = new JLabel("AI scan settings loaded");
        content.add(statusLabel);

        scrollPane.setViewportView(content);
        root.add(scrollPane, BorderLayout.CENTER);

        DocumentListener syncListener = new SyncingDocumentListener();
        profileNameField.getDocument().addDocumentListener(syncListener);
        baseUrlField.getDocument().addDocumentListener(syncListener);
        apiKeyField.getDocument().addDocumentListener(syncListener);
        modelField.getDocument().addDocumentListener(syncListener);
        temperatureField.getDocument().addDocumentListener(syncListener);
        maxTokensField.getDocument().addDocumentListener(syncListener);
        connectTimeoutField.getDocument().addDocumentListener(syncListener);
        readTimeoutField.getDocument().addDocumentListener(syncListener);
        maxConcurrencyField.getDocument().addDocumentListener(syncListener);
        perHostConcurrencyField.getDocument().addDocumentListener(syncListener);
        dedupeWindowField.getDocument().addDocumentListener(syncListener);
        rescanIntervalField.getDocument().addDocumentListener(syncListener);
        maxAnalysesField.getDocument().addDocumentListener(syncListener);
        enablePassiveAiScanning.addActionListener(event -> syncFromForm());
        profileSelector.addActionListener(event -> onProfileSelected());
        providerType.addActionListener(event -> syncFromForm());
        automationPolicy.addActionListener(event -> syncFromForm());
        rigorousMode.addActionListener(event -> syncFromForm());
        syncIssues.addActionListener(event -> syncFromForm());
        requireApproval.addActionListener(event -> syncFromForm());
        keepRawReasoning.addActionListener(event -> syncFromForm());
        saveButton.addActionListener(event -> syncFromForm());
        saveProfileButton.addActionListener(event -> saveProfile());
        deleteProfileButton.addActionListener(event -> deleteSelectedProfile());
        testModelButton.addActionListener(event -> testModelConnection());
        sweepButton.addActionListener(event -> runSweep());
        approveButton.addActionListener(event -> approveTask());
        rejectButton.addActionListener(event -> rejectTask());

        refreshProfileSelector();
        refresh();
        lastConfigChangedAt = System.currentTimeMillis();
        refreshTimer = new Timer(2000, event ->
        {
            if (scrollPane.isShowing())
            {
                refresh();
            }
        });
        refreshTimer.start();
    }

    public JComponent uiComponent()
    {
        return scrollPane;
    }

    private void onProfileSelected()
    {
        if (applyingProfile)
        {
            return;
        }
        ProfileOption option = (ProfileOption) profileSelector.getSelectedItem();
        if (option == null || CURRENT_PROFILE_ID.equals(option.id()))
        {
            profileNameField.setText("");
            return;
        }
        AiModelProfile profile = runtimeSettings.selectAiModelProfile(option.id());
        if (profile == null)
        {
            return;
        }
        applyingProfile = true;
        try
        {
            profileNameField.setText(profile.getName());
            providerType.setSelectedItem(profile.getProviderType());
            baseUrlField.setText(profile.getBaseUrl());
            apiKeyField.setText(profile.getApiKey());
            modelField.setText(profile.getModel());
            temperatureField.setText(Double.toString(profile.getTemperature()));
            maxTokensField.setText(Integer.toString(profile.getMaxTokens()));
            connectTimeoutField.setText(Integer.toString(profile.getConnectTimeoutMs()));
            readTimeoutField.setText(Integer.toString(profile.getReadTimeoutMs()));
        }
        finally
        {
            applyingProfile = false;
        }
        syncFromForm();
        statusLabel.setText("Switched to model profile: " + profile.getName());
    }

    private void saveProfile()
    {
        syncFromForm();
        String name = profileNameField.getText().trim();
        if (name.isBlank())
        {
            name = modelField.getText().trim();
        }
        if (name.isBlank())
        {
            statusLabel.setText("Enter a profile name or model first");
            return;
        }
        ProfileOption selected = (ProfileOption) profileSelector.getSelectedItem();
        String existingId = selected != null && !CURRENT_PROFILE_ID.equals(selected.id()) ? selected.id() : null;
        AiModelProfile profile = new AiModelProfile(
            existingId,
            name,
            (AiProviderType) providerType.getSelectedItem(),
            baseUrlField.getText(),
            apiKeyField.getText(),
            modelField.getText(),
            parseDouble(temperatureField.getText(), runtimeSettings.getAiTemperature()),
            parseInteger(maxTokensField.getText(), runtimeSettings.getAiMaxTokens()),
            parseInteger(connectTimeoutField.getText(), runtimeSettings.getAiConnectTimeoutMs()),
            parseInteger(readTimeoutField.getText(), runtimeSettings.getAiReadTimeoutMs())
        );
        runtimeSettings.saveAiModelProfile(profile);
        refreshProfileSelector();
        selectProfileOption(profile.getId());
        statusLabel.setText("Saved model profile: " + profile.getName());
    }

    private void deleteSelectedProfile()
    {
        ProfileOption selected = (ProfileOption) profileSelector.getSelectedItem();
        if (selected == null || CURRENT_PROFILE_ID.equals(selected.id()))
        {
            statusLabel.setText("Select a saved profile to delete");
            return;
        }
        runtimeSettings.deleteAiModelProfile(selected.id());
        refreshProfileSelector();
        profileNameField.setText("");
        statusLabel.setText("Deleted model profile");
    }

    private void testModelConnection()
    {
        testModelConnection(false);
    }

    private void testModelConnection(boolean automatic)
    {
        syncFromForm();
        if (!isAiModelConfigured())
        {
            updateModelTestSummary(false, runtimeSettings.getAiProviderType().name(), runtimeSettings.getAiModel(), -1L, "Model not configured");
            if (!automatic)
            {
                updateArea(modelTestArea, "Model is not fully configured yet.");
                statusLabel.setText("Model is not fully configured");
            }
            return;
        }
        if (modelTestInFlight)
        {
            return;
        }
        modelTestInFlight = true;
        statusLabel.setText("Testing model connectivity...");
        new Thread(() ->
        {
            try
            {
                AiModelClient.ModelConnectivityResult result = modelClient.testConnection(runtimeSettings);
                Map<String, Object> payload = new LinkedHashMap<>();
                payload.put("ok", result.ok());
                payload.put("provider", result.provider());
                payload.put("model", result.model());
                payload.put("durationMs", result.durationMs());
                payload.put("summary", result.summary());
                payload.put("tokenUsage", result.usage().toMap());
                payload.put("structured", result.structured());
                SwingUtilities.invokeLater(() ->
                {
                    updateModelTestSummary(true, result.provider(), result.model(), result.durationMs(), result.summary());
                    updateArea(modelTestArea, pretty(payload));
                    if (!automatic)
                    {
                        statusLabel.setText("Model test succeeded in " + result.durationMs() + " ms");
                    }
                });
            }
            catch (Exception e)
            {
                Map<String, Object> payload = new LinkedHashMap<>();
                payload.put("ok", false);
                payload.put("provider", runtimeSettings.getAiProviderType().name());
                payload.put("model", runtimeSettings.getAiModel());
                payload.put("error", e.getMessage());
                SwingUtilities.invokeLater(() ->
                {
                    updateModelTestSummary(false, runtimeSettings.getAiProviderType().name(), runtimeSettings.getAiModel(), -1L, e.getMessage());
                    updateArea(modelTestArea, pretty(payload));
                    if (!automatic)
                    {
                        statusLabel.setText("Model test failed: " + e.getMessage());
                    }
                });
            }
            finally
            {
                lastAutoModelTestAt = System.currentTimeMillis();
                lastModelTestFingerprint = currentModelFingerprint();
                modelTestInFlight = false;
            }
        }, "burp-mcp-ai-model-test").start();
    }

    private void syncFromForm()
    {
        if (applyingProfile)
        {
            return;
        }
        runtimeSettings.setPassiveAiScanningEnabled(enablePassiveAiScanning.isSelected());
        runtimeSettings.setAiProviderType((AiProviderType) providerType.getSelectedItem());
        runtimeSettings.setAiBaseUrl(baseUrlField.getText());
        runtimeSettings.setAiApiKey(apiKeyField.getText());
        runtimeSettings.setAiModel(modelField.getText());
        runtimeSettings.setAiTemperature(parseDouble(temperatureField.getText(), runtimeSettings.getAiTemperature()));
        runtimeSettings.setAiMaxTokens(parseInteger(maxTokensField.getText(), runtimeSettings.getAiMaxTokens()));
        runtimeSettings.setAiConnectTimeoutMs(parseInteger(connectTimeoutField.getText(), runtimeSettings.getAiConnectTimeoutMs()));
        runtimeSettings.setAiReadTimeoutMs(parseInteger(readTimeoutField.getText(), runtimeSettings.getAiReadTimeoutMs()));
        runtimeSettings.setPassiveAiAutomationPolicy((PassiveAiAutomationPolicy) automationPolicy.getSelectedItem());
        runtimeSettings.setPassiveAiMaxConcurrency(parseInteger(maxConcurrencyField.getText(), runtimeSettings.getPassiveAiMaxConcurrency()));
        runtimeSettings.setPassiveAiPerHostConcurrency(parseInteger(perHostConcurrencyField.getText(), runtimeSettings.getPassiveAiPerHostConcurrency()));
        runtimeSettings.setPassiveAiDedupeWindowSec(parseInteger(dedupeWindowField.getText(), runtimeSettings.getPassiveAiDedupeWindowSec()));
        runtimeSettings.setPassiveAiRescanIntervalMin(parseInteger(rescanIntervalField.getText(), runtimeSettings.getPassiveAiRescanIntervalMin()));
        runtimeSettings.setPassiveAiMaxAnalysesPerEndpoint(parseInteger(maxAnalysesField.getText(), runtimeSettings.getPassiveAiMaxAnalysesPerEndpoint()));
        runtimeSettings.setPassiveAiRigorousMode(rigorousMode.isSelected());
        runtimeSettings.setPassiveAiSyncIssues(syncIssues.isSelected());
        runtimeSettings.setPassiveAiRequireApproval(requireApproval.isSelected());
        runtimeSettings.setPassiveAiKeepRawReasoning(keepRawReasoning.isSelected());
        lastConfigChangedAt = System.currentTimeMillis();
        statusLabel.setText("Saved passive AI scan settings");
    }

    private void runSweep()
    {
        new Thread(() ->
        {
            try
            {
                Map<String, Object> result = forceSweepSupplier.get();
                SwingUtilities.invokeLater(() ->
                {
                    statusLabel.setText("Sweep executed");
                    updateArea(statusArea, pretty(result));
                    refresh();
                });
            }
            catch (Exception e)
            {
                SwingUtilities.invokeLater(() -> statusLabel.setText("Sweep failed: " + e.getMessage()));
            }
        }, "burp-mcp-ai-force-sweep").start();
    }

    private void approveTask()
    {
        runTaskAction(approveTaskFunction, "approved");
    }

    private void rejectTask()
    {
        runTaskAction(rejectTaskFunction, "rejected");
    }

    private void runTaskAction(Function<String, Map<String, Object>> action, String verb)
    {
        String taskId = taskIdField.getText().trim();
        if (taskId.isBlank())
        {
            statusLabel.setText("Enter a task id first");
            return;
        }
        new Thread(() ->
        {
            try
            {
                Map<String, Object> result = action.apply(taskId);
                SwingUtilities.invokeLater(() ->
                {
                    statusLabel.setText("Task " + verb + ": " + taskId);
                    updateArea(statusArea, pretty(result));
                    refresh();
                });
            }
            catch (Exception e)
            {
                SwingUtilities.invokeLater(() -> statusLabel.setText("Task action failed: " + e.getMessage()));
            }
        }, "burp-mcp-ai-task-action").start();
    }

    private void refresh()
    {
        try
        {
            Map<String, Object> status = statusSupplier.get();
            updateTokenUsageSummary(status);
            updateArea(statusArea, pretty(status));
            List<Map<String, Object>> recentTasks = recentTasksSupplier.get();
            refreshRiskFilterOptions(recentTasks);
            updateArea(recentTasksArea, pretty(filterTasks(recentTasks)));
            updateArea(pendingArea, pretty(pendingApprovalsSupplier.get()));
            maybeAutoTestModel();
        }
        catch (Exception e)
        {
            statusLabel.setText("Refresh failed: " + e.getMessage());
        }
    }

    @SuppressWarnings("unchecked")
    private void updateTokenUsageSummary(Map<String, Object> status)
    {
        Object usageObject = status.get("sessionTokenUsage");
        if (!(usageObject instanceof Map<?, ?> usage))
        {
            tokenTotalValueLabel.setText("0");
            tokenInputValueLabel.setText("0");
            tokenOutputValueLabel.setText("0");
            tokenCachedValueLabel.setText("0");
            clearTable(dailyTokenUsageModel);
            clearTable(dailyProfileTokenUsageModel);
            return;
        }
        long input = longValue(((Map<String, Object>) usage).get("inputTokens"));
        long output = longValue(((Map<String, Object>) usage).get("outputTokens"));
        long total = longValue(((Map<String, Object>) usage).get("totalTokens"));
        long cached = longValue(((Map<String, Object>) usage).get("cachedInputTokens"));
        tokenTotalValueLabel.setText(formatLong(total));
        tokenInputValueLabel.setText(formatLong(input));
        tokenOutputValueLabel.setText(formatLong(output));
        tokenCachedValueLabel.setText(formatLong(cached));
        updateDailyTokenUsageTable(status.get("dailyTokenUsage"));
        updateDailyProfileTokenUsageTable(status.get("dailyProfileTokenUsage"));
    }

    private void refreshProfileSelector()
    {
        String selectedId = runtimeSettings.getAiSelectedProfileId();
        applyingProfile = true;
        try
        {
            profileSelector.removeAllItems();
            profileSelector.addItem(new ProfileOption(CURRENT_PROFILE_ID, "Current settings"));
            for (AiModelProfile profile : runtimeSettings.getAiModelProfiles())
            {
                profileSelector.addItem(new ProfileOption(profile.getId(), profile.getName()));
            }
            if (selectedId != null)
            {
                selectProfileOption(selectedId);
            }
            else
            {
                profileSelector.setSelectedIndex(0);
            }
        }
        finally
        {
            applyingProfile = false;
        }
    }

    private void selectProfileOption(String profileId)
    {
        for (int i = 0; i < profileSelector.getItemCount(); i++)
        {
            ProfileOption option = profileSelector.getItemAt(i);
            if (option != null && profileId.equals(option.id()))
            {
                profileSelector.setSelectedIndex(i);
                return;
            }
        }
        profileSelector.setSelectedIndex(0);
    }

    private void updateArea(JTextArea area, String text)
    {
        if (!text.equals(area.getText()))
        {
            area.setText(text);
            area.setCaretPosition(0);
        }
    }

    private void refreshRiskFilterOptions(List<Map<String, Object>> tasks)
    {
        String selected = (String) riskFilter.getSelectedItem();
        LinkedHashMap<String, String> values = new LinkedHashMap<>();
        values.put("All risks", "All risks");
        for (Map<String, Object> task : tasks)
        {
            Object labelsObject = task.get("riskLabels");
            if (!(labelsObject instanceof List<?> labels))
            {
                continue;
            }
            for (Object labelObject : labels)
            {
                if (labelObject == null)
                {
                    continue;
                }
                String label = String.valueOf(labelObject);
                if (!label.isBlank())
                {
                    values.put(label, label);
                }
            }
        }

        riskFilter.removeAllItems();
        for (String value : values.keySet())
        {
            riskFilter.addItem(value);
        }
        if (selected != null && values.containsKey(selected))
        {
            riskFilter.setSelectedItem(selected);
        }
        else
        {
            riskFilter.setSelectedIndex(0);
        }
    }

    private List<Map<String, Object>> filterTasks(List<Map<String, Object>> tasks)
    {
        String selectedRisk = (String) riskFilter.getSelectedItem();
        String selectedVerification = (String) verificationFilter.getSelectedItem();
        return tasks.stream()
            .filter(task -> matchesRisk(task, selectedRisk))
            .filter(task -> matchesVerification(task, selectedVerification))
            .toList();
    }

    private boolean matchesRisk(Map<String, Object> task, String selectedRisk)
    {
        if (selectedRisk == null || "All risks".equals(selectedRisk))
        {
            return true;
        }
        Object labelsObject = task.get("riskLabels");
        if (!(labelsObject instanceof List<?> labels))
        {
            return false;
        }
        for (Object labelObject : labels)
        {
            if (selectedRisk.equals(String.valueOf(labelObject)))
            {
                return true;
            }
        }
        return false;
    }

    private boolean matchesVerification(Map<String, Object> task, String selectedVerification)
    {
        if (selectedVerification == null || "All verification".equals(selectedVerification))
        {
            return true;
        }
        boolean verified = Boolean.TRUE.equals(task.get("verificationConfirmed"));
        return switch (selectedVerification)
        {
            case "Verified only" -> verified;
            case "Unverified only" -> !verified;
            case "OOB pending" -> !verified && hasPendingOob(task);
            default -> true;
        };
    }

    private boolean hasPendingOob(Map<String, Object> task)
    {
        Object executedObject = task.get("executedActions");
        if (!(executedObject instanceof List<?> actions))
        {
            return false;
        }
        for (Object actionObject : actions)
        {
            if (!(actionObject instanceof Map<?, ?> action))
            {
                continue;
            }
            if (!"start_single_oob_probe".equals(String.valueOf(action.get("type"))))
            {
                continue;
            }
            return !Boolean.TRUE.equals(action.get("verified"));
        }
        return false;
    }

    private String pretty(Object value)
    {
        try
        {
            return new String(Jsons.MAPPER.writerWithDefaultPrettyPrinter().writeValueAsBytes(value), StandardCharsets.UTF_8);
        }
        catch (Exception e)
        {
            return String.valueOf(value);
        }
    }

    private void updateModelTestSummary(boolean ok, String provider, String model, long durationMs, String message)
    {
        modelStatusValueLabel.setText(ok ? "Available" : "Unavailable");
        modelStatusValueLabel.setForeground(ok ? new Color(0, 128, 0) : Color.RED);
        modelProviderValueLabel.setText(safe(provider));
        modelNameValueLabel.setText(safe(model));
        modelLatencyValueLabel.setText(durationMs >= 0 ? durationMs + " ms" : safe(message));
    }

    private String safe(String value)
    {
        return value == null || value.isBlank() ? "-" : value;
    }

    private void maybeAutoTestModel()
    {
        if (!scrollPane.isShowing() || modelTestInFlight || !isAiModelConfigured())
        {
            return;
        }
        long now = System.currentTimeMillis();
        if (now - lastConfigChangedAt < 1500L)
        {
            return;
        }
        String fingerprint = currentModelFingerprint();
        if (fingerprint.equals(lastModelTestFingerprint) && now - lastAutoModelTestAt < 300000L)
        {
            return;
        }
        testModelConnection(true);
    }

    private boolean isAiModelConfigured()
    {
        return !runtimeSettings.getAiBaseUrl().isBlank()
            && !runtimeSettings.getAiApiKey().isBlank()
            && !runtimeSettings.getAiModel().isBlank();
    }

    private String currentModelFingerprint()
    {
        return runtimeSettings.getAiProviderType().name()
            + "|"
            + runtimeSettings.getAiBaseUrl()
            + "|"
            + runtimeSettings.getAiModel()
            + "|"
            + runtimeSettings.getAiApiKey().hashCode();
    }

    private JLabel metricValue(String text)
    {
        JLabel label = new JLabel(text);
        label.setFont(MONOSPACED_FONT.deriveFont(Font.BOLD));
        return label;
    }

    private JPanel metricCell(String title, JLabel value)
    {
        JPanel cell = new JPanel(new BorderLayout(0, 2));
        JLabel caption = new JLabel(title);
        caption.setForeground(Color.DARK_GRAY);
        cell.add(caption, BorderLayout.NORTH);
        cell.add(value, BorderLayout.CENTER);
        return cell;
    }

    private JComponent sectionTitle(String text)
    {
        JLabel label = new JLabel(text);
        label.setBorder(BorderFactory.createEmptyBorder(10, 0, 6, 0));
        return label;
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
        row.add(new JLabel(label + ":"), BorderLayout.NORTH);
        JScrollPane pane = new JScrollPane(area, JScrollPane.VERTICAL_SCROLLBAR_ALWAYS, JScrollPane.HORIZONTAL_SCROLLBAR_ALWAYS);
        pane.setPreferredSize(new Dimension(720, Math.max(120, area.getRows() * 18)));
        row.add(pane, BorderLayout.CENTER);
        row.setBorder(BorderFactory.createEmptyBorder(0, 0, 8, 0));
        return row;
    }

    private JComponent wrapTable(String label, JTable table, int preferredHeight)
    {
        JPanel row = new JPanel(new BorderLayout(8, 0));
        row.add(new JLabel(label + ":"), BorderLayout.NORTH);
        JScrollPane pane = new JScrollPane(table, JScrollPane.VERTICAL_SCROLLBAR_ALWAYS, JScrollPane.HORIZONTAL_SCROLLBAR_AS_NEEDED);
        pane.setPreferredSize(new Dimension(720, preferredHeight));
        row.add(pane, BorderLayout.CENTER);
        row.setBorder(BorderFactory.createEmptyBorder(0, 0, 8, 0));
        return row;
    }

    private void configureTextArea(JTextArea area, int rows)
    {
        area.setRows(rows);
        area.setEditable(false);
        area.setLineWrap(false);
        area.setFont(MONOSPACED_FONT);
    }

    private JTable createTable(DefaultTableModel model)
    {
        JTable table = new JTable(model);
        table.setFillsViewportHeight(true);
        table.setRowHeight(24);
        table.setFont(MONOSPACED_FONT);
        table.getTableHeader().setReorderingAllowed(false);
        return table;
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

    private double parseDouble(String value, double fallback)
    {
        try
        {
            return Double.parseDouble(value.trim());
        }
        catch (RuntimeException e)
        {
            return fallback;
        }
    }

    private long longValue(Object value)
    {
        if (value instanceof Number number)
        {
            return number.longValue();
        }
        if (value == null)
        {
            return 0L;
        }
        try
        {
            return Long.parseLong(String.valueOf(value));
        }
        catch (RuntimeException e)
        {
            return 0L;
        }
    }

    private String formatLong(long value)
    {
        return String.format("%,d", value);
    }

    private void clearTable(DefaultTableModel model)
    {
        model.setRowCount(0);
    }

    @SuppressWarnings("unchecked")
    private void updateDailyTokenUsageTable(Object usageObject)
    {
        clearTable(dailyTokenUsageModel);
        if (!(usageObject instanceof Map<?, ?> usageMap) || usageMap.isEmpty())
        {
            return;
        }
        List<String> days = new ArrayList<>();
        for (Object key : usageMap.keySet())
        {
            days.add(String.valueOf(key));
        }
        days.sort(String::compareTo);
        for (int i = days.size() - 1; i >= 0; i--)
        {
            String day = days.get(i);
            Object rowObject = ((Map<String, Object>) usageMap).get(day);
            if (!(rowObject instanceof Map<?, ?> row))
            {
                continue;
            }
            dailyTokenUsageModel.addRow(new Object[]{
                day,
                formatLong(longValue(row.get("inputTokens"))),
                formatLong(longValue(row.get("outputTokens"))),
                formatLong(longValue(row.get("totalTokens"))),
                formatLong(longValue(row.get("cachedInputTokens")))
            });
        }
    }

    @SuppressWarnings("unchecked")
    private void updateDailyProfileTokenUsageTable(Object usageObject)
    {
        clearTable(dailyProfileTokenUsageModel);
        if (!(usageObject instanceof Map<?, ?> usageMap) || usageMap.isEmpty())
        {
            return;
        }
        List<String> days = new ArrayList<>();
        for (Object key : usageMap.keySet())
        {
            days.add(String.valueOf(key));
        }
        days.sort(String::compareTo);
        for (int i = days.size() - 1; i >= 0; i--)
        {
            String day = days.get(i);
            Object profileRowsObject = ((Map<String, Object>) usageMap).get(day);
            if (!(profileRowsObject instanceof Map<?, ?> profileRows) || profileRows.isEmpty())
            {
                continue;
            }
            List<String> profileKeys = new ArrayList<>();
            for (Object key : profileRows.keySet())
            {
                profileKeys.add(String.valueOf(key));
            }
            profileKeys.sort(String::compareTo);
            for (String profileKey : profileKeys)
            {
                Object rowObject = ((Map<String, Object>) profileRows).get(profileKey);
                if (!(rowObject instanceof Map<?, ?> row))
                {
                    continue;
                }
                Object rawLabel = row.containsKey("profileLabel") ? row.get("profileLabel") : profileKey;
                dailyProfileTokenUsageModel.addRow(new Object[]{
                    day,
                    String.valueOf(rawLabel),
                    formatLong(longValue(row.get("inputTokens"))),
                    formatLong(longValue(row.get("outputTokens"))),
                    formatLong(longValue(row.get("totalTokens"))),
                    formatLong(longValue(row.get("cachedInputTokens")))
                });
            }
        }
    }

    @SuppressWarnings("unchecked")
    private String formatDailyUsage(Object usageObject)
    {
        if (!(usageObject instanceof Map<?, ?> usageMap) || usageMap.isEmpty())
        {
            return "No daily token usage yet.";
        }
        List<String> days = new ArrayList<>();
        for (Object key : usageMap.keySet())
        {
            days.add(String.valueOf(key));
        }
        days.sort(String::compareTo);

        StringBuilder builder = new StringBuilder();
        builder.append(String.format("%-12s  %12s  %12s  %12s  %12s%n", "Day", "Input", "Output", "Total", "Cached"));
        builder.append(String.format("%-12s  %12s  %12s  %12s  %12s%n", "------------", "------------", "------------", "------------", "------------"));
        for (int i = days.size() - 1; i >= 0; i--)
        {
            String day = days.get(i);
            Object rowObject = ((Map<String, Object>) usageMap).get(day);
            if (!(rowObject instanceof Map<?, ?> row))
            {
                continue;
            }
            builder.append(String.format(
                "%-12s  %12d  %12d  %12d%n",
                day,
                longValue(row.get("inputTokens")),
                longValue(row.get("outputTokens")),
                longValue(row.get("totalTokens")),
                longValue(row.get("cachedInputTokens"))
            ));
        }
        return builder.toString().trim();
    }

    @SuppressWarnings("unchecked")
    private String formatDailyProfileUsage(Object usageObject)
    {
        if (!(usageObject instanceof Map<?, ?> usageMap) || usageMap.isEmpty())
        {
            return "No per-profile token usage yet.";
        }
        List<String> days = new ArrayList<>();
        for (Object key : usageMap.keySet())
        {
            days.add(String.valueOf(key));
        }
        days.sort(String::compareTo);

        StringBuilder builder = new StringBuilder();
        for (int i = days.size() - 1; i >= 0; i--)
        {
            String day = days.get(i);
            Object profileRowsObject = ((Map<String, Object>) usageMap).get(day);
            if (!(profileRowsObject instanceof Map<?, ?> profileRows) || profileRows.isEmpty())
            {
                continue;
            }
            if (builder.length() > 0)
            {
                builder.append("\n\n");
            }
            builder.append(day).append('\n');
            builder.append(String.format("%-34s  %12s  %12s  %12s  %12s%n", "Profile", "Input", "Output", "Total", "Cached"));
            builder.append(String.format("%-34s  %12s  %12s  %12s  %12s%n", "----------------------------------", "------------", "------------", "------------", "------------"));

            List<String> profileKeys = new ArrayList<>();
            for (Object key : profileRows.keySet())
            {
                profileKeys.add(String.valueOf(key));
            }
            profileKeys.sort(String::compareTo);
            for (String profileKey : profileKeys)
            {
                Object rowObject = ((Map<String, Object>) profileRows).get(profileKey);
                if (!(rowObject instanceof Map<?, ?> row))
                {
                    continue;
                }
                Object rawLabel = row.containsKey("profileLabel") ? row.get("profileLabel") : profileKey;
                String label = String.valueOf(rawLabel);
                if (label.length() > 34)
                {
                    label = label.substring(0, 31) + "...";
                }
                builder.append(String.format(
                    "%-34s  %12d  %12d  %12d  %12d%n",
                    label,
                    longValue(row.get("inputTokens")),
                    longValue(row.get("outputTokens")),
                    longValue(row.get("totalTokens")),
                    longValue(row.get("cachedInputTokens"))
                ));
            }
        }
        return builder.toString().trim();
    }

    private record ProfileOption(String id, String label)
    {
        @Override
        public String toString()
        {
            return label;
        }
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
