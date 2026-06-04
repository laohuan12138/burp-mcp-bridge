package com.gq.burp.mcp.config;

import burp.api.montoya.persistence.PersistedObject;
import com.gq.burp.mcp.ai.AiModelProfile;
import com.gq.burp.mcp.ai.AiProviderType;
import com.gq.burp.mcp.ai.PassiveAiAutomationPolicy;
import com.gq.burp.mcp.security.AccessLevel;
import com.gq.burp.mcp.util.Jsons;

import java.security.SecureRandom;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

public class RuntimeSettings
{
    private static final String KEY_DEFAULT_ACCESS_LEVEL = "defaultAccessLevel";
    private static final String KEY_REQUIRE_OPERATOR_CONFIRM = "requireOperatorConfirm";
    private static final String KEY_REQUIRE_ACTIVE_CONFIRM = "requireActiveConfirm";
    private static final String KEY_AUTH_TOKEN = "authToken";
    private static final String KEY_ALLOWED_HOSTS = "allowedHosts";
    private static final String KEY_BLOCK_PRODUCTION_SCANS = "blockProductionScans";
    private static final String KEY_PRODUCTION_HOST_PATTERNS = "productionHostPatterns";
    private static final String KEY_HTTP_TIMEOUT_MS = "httpTimeoutMs";
    private static final String KEY_HISTORY_CACHE_TTL_MS = "historyCacheTtlMs";
    private static final String KEY_HISTORY_MAX_ENTRIES = "historyMaxEntries";
    private static final String KEY_REPLAY_RETRY_COUNT = "replayRetryCount";
    private static final String KEY_INDEX_DB_DIRECTORY = "indexDbDirectory";
    private static final String KEY_BIND_HOST = "bindHost";
    private static final String KEY_REMOTE_CLIENT_ALLOWLIST = "remoteClientAllowlist";
    private static final String KEY_PASSIVE_AI_SCANNING_ENABLED = "passiveAiScanningEnabled";
    private static final String KEY_AI_PROVIDER_TYPE = "aiProviderType";
    private static final String KEY_AI_BASE_URL = "aiBaseUrl";
    private static final String KEY_AI_API_KEY = "aiApiKey";
    private static final String KEY_AI_MODEL = "aiModel";
    private static final String KEY_AI_TEMPERATURE = "aiTemperature";
    private static final String KEY_AI_MAX_TOKENS = "aiMaxTokens";
    private static final String KEY_AI_CONNECT_TIMEOUT_MS = "aiConnectTimeoutMs";
    private static final String KEY_AI_READ_TIMEOUT_MS = "aiReadTimeoutMs";
    private static final String KEY_AI_MODEL_PROFILES = "aiModelProfiles";
    private static final String KEY_AI_SELECTED_PROFILE_ID = "aiSelectedProfileId";
    private static final String KEY_PASSIVE_AI_AUTOMATION_POLICY = "passiveAiAutomationPolicy";
    private static final String KEY_PASSIVE_AI_MAX_CONCURRENCY = "passiveAiMaxConcurrency";
    private static final String KEY_PASSIVE_AI_PER_HOST_CONCURRENCY = "passiveAiPerHostConcurrency";
    private static final String KEY_PASSIVE_AI_DEDUPE_WINDOW_SEC = "passiveAiDedupeWindowSec";
    private static final String KEY_PASSIVE_AI_RESCAN_INTERVAL_MIN = "passiveAiRescanIntervalMin";
    private static final String KEY_PASSIVE_AI_MAX_ANALYSES_PER_ENDPOINT = "passiveAiMaxAnalysesPerEndpoint";
    private static final String KEY_PASSIVE_AI_SYNC_ISSUES = "passiveAiSyncIssues";
    private static final String KEY_PASSIVE_AI_REQUIRE_APPROVAL = "passiveAiRequireApproval";
    private static final String KEY_PASSIVE_AI_KEEP_RAW_REASONING = "passiveAiKeepRawReasoning";
    private static final String KEY_PASSIVE_AI_RIGOROUS_MODE = "passiveAiRigorousMode";
    private static final String KEY_AI_DAILY_TOKEN_USAGE = "aiDailyTokenUsage";
    private static final String KEY_AI_DAILY_PROFILE_TOKEN_USAGE = "aiDailyProfileTokenUsage";

    private final PersistedObject store;
    private volatile AccessLevel defaultAccessLevel;
    private volatile boolean requireOperatorConfirm;
    private volatile boolean requireActiveConfirm;
    private volatile String authToken;
    private volatile String allowedHosts;
    private volatile boolean blockProductionScans;
    private volatile String productionHostPatterns;
    private volatile int httpTimeoutMs;
    private volatile int historyCacheTtlMs;
    private volatile int historyMaxEntries;
    private volatile int replayRetryCount;
    private volatile String indexDbDirectory;
    private volatile String bindHost;
    private volatile String remoteClientAllowlist;
    private volatile boolean passiveAiScanningEnabled;
    private volatile AiProviderType aiProviderType;
    private volatile String aiBaseUrl;
    private volatile String aiApiKey;
    private volatile String aiModel;
    private volatile double aiTemperature;
    private volatile int aiMaxTokens;
    private volatile int aiConnectTimeoutMs;
    private volatile int aiReadTimeoutMs;
    private volatile List<AiModelProfile> aiModelProfiles;
    private volatile String aiSelectedProfileId;
    private volatile PassiveAiAutomationPolicy passiveAiAutomationPolicy;
    private volatile int passiveAiMaxConcurrency;
    private volatile int passiveAiPerHostConcurrency;
    private volatile int passiveAiDedupeWindowSec;
    private volatile int passiveAiRescanIntervalMin;
    private volatile int passiveAiMaxAnalysesPerEndpoint;
    private volatile boolean passiveAiSyncIssues;
    private volatile boolean passiveAiRequireApproval;
    private volatile boolean passiveAiKeepRawReasoning;
    private volatile boolean passiveAiRigorousMode;
    private volatile Map<String, Map<String, Long>> aiDailyTokenUsage;
    private volatile Map<String, Map<String, Map<String, Object>>> aiDailyProfileTokenUsage;
    private volatile Path externalStateDirectory;

    public RuntimeSettings(PersistedObject store)
    {
        this.store = store;
        load();
    }

    public synchronized void load()
    {
        String persistedLevel = store.getString(KEY_DEFAULT_ACCESS_LEVEL);
        defaultAccessLevel = persistedLevel == null ? AccessLevel.READ_ONLY : AccessLevel.valueOf(persistedLevel);

        Boolean persistedOperatorConfirm = store.getBoolean(KEY_REQUIRE_OPERATOR_CONFIRM);
        requireOperatorConfirm = persistedOperatorConfirm == null || persistedOperatorConfirm;

        Boolean persistedActiveConfirm = store.getBoolean(KEY_REQUIRE_ACTIVE_CONFIRM);
        requireActiveConfirm = persistedActiveConfirm == null || persistedActiveConfirm;

        String persistedToken = normalizeToken(store.getString(KEY_AUTH_TOKEN));
        authToken = persistedToken == null ? generateToken() : persistedToken;

        String persistedAllowedHosts = store.getString(KEY_ALLOWED_HOSTS);
        allowedHosts = persistedAllowedHosts == null ? "" : persistedAllowedHosts;

        Boolean persistedBlockProductionScans = store.getBoolean(KEY_BLOCK_PRODUCTION_SCANS);
        blockProductionScans = persistedBlockProductionScans != null && persistedBlockProductionScans;

        String persistedProductionHostPatterns = store.getString(KEY_PRODUCTION_HOST_PATTERNS);
        productionHostPatterns = persistedProductionHostPatterns == null ? "prod,production,live" : persistedProductionHostPatterns;

        Integer persistedHttpTimeout = store.getInteger(KEY_HTTP_TIMEOUT_MS);
        httpTimeoutMs = persistedHttpTimeout == null ? 30000 : persistedHttpTimeout;

        Integer persistedHistoryCacheTtl = store.getInteger(KEY_HISTORY_CACHE_TTL_MS);
        historyCacheTtlMs = persistedHistoryCacheTtl == null ? 1500 : persistedHistoryCacheTtl;

        Integer persistedHistoryMaxEntries = store.getInteger(KEY_HISTORY_MAX_ENTRIES);
        historyMaxEntries = persistedHistoryMaxEntries == null ? 3000 : persistedHistoryMaxEntries;

        Integer persistedReplayRetryCount = store.getInteger(KEY_REPLAY_RETRY_COUNT);
        replayRetryCount = persistedReplayRetryCount == null ? 1 : persistedReplayRetryCount;

        String persistedIndexDbDirectory = store.getString(KEY_INDEX_DB_DIRECTORY);
        indexDbDirectory = persistedIndexDbDirectory == null ? "" : persistedIndexDbDirectory;

        bindHost = PluginConfig.normalizeBindHost(store.getString(KEY_BIND_HOST));

        String persistedRemoteClientAllowlist = store.getString(KEY_REMOTE_CLIENT_ALLOWLIST);
        remoteClientAllowlist = persistedRemoteClientAllowlist == null ? "" : persistedRemoteClientAllowlist;

        Boolean persistedPassiveAiScanningEnabled = store.getBoolean(KEY_PASSIVE_AI_SCANNING_ENABLED);
        passiveAiScanningEnabled = persistedPassiveAiScanningEnabled != null && persistedPassiveAiScanningEnabled;

        String persistedAiProviderType = store.getString(KEY_AI_PROVIDER_TYPE);
        aiProviderType = persistedAiProviderType == null ? AiProviderType.OPENAI_COMPATIBLE : AiProviderType.valueOf(persistedAiProviderType);

        String persistedAiBaseUrl = store.getString(KEY_AI_BASE_URL);
        aiBaseUrl = persistedAiBaseUrl == null ? "" : persistedAiBaseUrl;

        String persistedAiApiKey = store.getString(KEY_AI_API_KEY);
        aiApiKey = persistedAiApiKey == null ? "" : persistedAiApiKey;

        String persistedAiModel = store.getString(KEY_AI_MODEL);
        aiModel = persistedAiModel == null ? "" : persistedAiModel;

        String persistedAiTemperature = store.getString(KEY_AI_TEMPERATURE);
        aiTemperature = parseDouble(persistedAiTemperature, 0.2d);

        Integer persistedAiMaxTokens = store.getInteger(KEY_AI_MAX_TOKENS);
        aiMaxTokens = persistedAiMaxTokens == null ? 1500 : persistedAiMaxTokens;

        Integer persistedAiConnectTimeoutMs = store.getInteger(KEY_AI_CONNECT_TIMEOUT_MS);
        aiConnectTimeoutMs = persistedAiConnectTimeoutMs == null ? 5000 : persistedAiConnectTimeoutMs;

        Integer persistedAiReadTimeoutMs = store.getInteger(KEY_AI_READ_TIMEOUT_MS);
        aiReadTimeoutMs = persistedAiReadTimeoutMs == null ? 30000 : persistedAiReadTimeoutMs;

        aiModelProfiles = loadProfiles(store.getString(KEY_AI_MODEL_PROFILES));
        aiSelectedProfileId = emptyToNull(store.getString(KEY_AI_SELECTED_PROFILE_ID));

        String persistedPassiveAiAutomationPolicy = store.getString(KEY_PASSIVE_AI_AUTOMATION_POLICY);
        passiveAiAutomationPolicy = persistedPassiveAiAutomationPolicy == null
            ? PassiveAiAutomationPolicy.LOW_RISK_AUTO_WITH_APPROVAL
            : PassiveAiAutomationPolicy.valueOf(persistedPassiveAiAutomationPolicy);

        Integer persistedPassiveAiMaxConcurrency = store.getInteger(KEY_PASSIVE_AI_MAX_CONCURRENCY);
        passiveAiMaxConcurrency = persistedPassiveAiMaxConcurrency == null ? 2 : persistedPassiveAiMaxConcurrency;

        Integer persistedPassiveAiPerHostConcurrency = store.getInteger(KEY_PASSIVE_AI_PER_HOST_CONCURRENCY);
        passiveAiPerHostConcurrency = persistedPassiveAiPerHostConcurrency == null ? 1 : persistedPassiveAiPerHostConcurrency;

        Integer persistedPassiveAiDedupeWindowSec = store.getInteger(KEY_PASSIVE_AI_DEDUPE_WINDOW_SEC);
        passiveAiDedupeWindowSec = persistedPassiveAiDedupeWindowSec == null ? 300 : persistedPassiveAiDedupeWindowSec;

        Integer persistedPassiveAiRescanIntervalMin = store.getInteger(KEY_PASSIVE_AI_RESCAN_INTERVAL_MIN);
        passiveAiRescanIntervalMin = persistedPassiveAiRescanIntervalMin == null ? 30 : persistedPassiveAiRescanIntervalMin;

        Integer persistedPassiveAiMaxAnalysesPerEndpoint = store.getInteger(KEY_PASSIVE_AI_MAX_ANALYSES_PER_ENDPOINT);
        passiveAiMaxAnalysesPerEndpoint = persistedPassiveAiMaxAnalysesPerEndpoint == null ? 3 : persistedPassiveAiMaxAnalysesPerEndpoint;

        Boolean persistedPassiveAiSyncIssues = store.getBoolean(KEY_PASSIVE_AI_SYNC_ISSUES);
        passiveAiSyncIssues = persistedPassiveAiSyncIssues == null || persistedPassiveAiSyncIssues;

        Boolean persistedPassiveAiRequireApproval = store.getBoolean(KEY_PASSIVE_AI_REQUIRE_APPROVAL);
        passiveAiRequireApproval = persistedPassiveAiRequireApproval == null || persistedPassiveAiRequireApproval;

        Boolean persistedPassiveAiKeepRawReasoning = store.getBoolean(KEY_PASSIVE_AI_KEEP_RAW_REASONING);
        passiveAiKeepRawReasoning = persistedPassiveAiKeepRawReasoning != null && persistedPassiveAiKeepRawReasoning;

        Boolean persistedPassiveAiRigorousMode = store.getBoolean(KEY_PASSIVE_AI_RIGOROUS_MODE);
        passiveAiRigorousMode = persistedPassiveAiRigorousMode != null && persistedPassiveAiRigorousMode;

        aiDailyTokenUsage = loadDailyTokenUsage(store.getString(KEY_AI_DAILY_TOKEN_USAGE));
        aiDailyProfileTokenUsage = loadDailyProfileTokenUsage(store.getString(KEY_AI_DAILY_PROFILE_TOKEN_USAGE));

        save();
    }

    public synchronized void save()
    {
        store.setString(KEY_DEFAULT_ACCESS_LEVEL, defaultAccessLevel.name());
        store.setBoolean(KEY_REQUIRE_OPERATOR_CONFIRM, requireOperatorConfirm);
        store.setBoolean(KEY_REQUIRE_ACTIVE_CONFIRM, requireActiveConfirm);
        store.setString(KEY_AUTH_TOKEN, authToken == null ? "" : authToken);
        store.setString(KEY_ALLOWED_HOSTS, allowedHosts == null ? "" : allowedHosts);
        store.setBoolean(KEY_BLOCK_PRODUCTION_SCANS, blockProductionScans);
        store.setString(KEY_PRODUCTION_HOST_PATTERNS, productionHostPatterns == null ? "" : productionHostPatterns);
        store.setInteger(KEY_HTTP_TIMEOUT_MS, httpTimeoutMs);
        store.setInteger(KEY_HISTORY_CACHE_TTL_MS, historyCacheTtlMs);
        store.setInteger(KEY_HISTORY_MAX_ENTRIES, historyMaxEntries);
        store.setInteger(KEY_REPLAY_RETRY_COUNT, replayRetryCount);
        store.setString(KEY_INDEX_DB_DIRECTORY, indexDbDirectory == null ? "" : indexDbDirectory);
        store.setString(KEY_BIND_HOST, bindHost == null ? PluginConfig.LOOPBACK_BIND_HOST : bindHost);
        store.setString(KEY_REMOTE_CLIENT_ALLOWLIST, remoteClientAllowlist == null ? "" : remoteClientAllowlist);
        store.setBoolean(KEY_PASSIVE_AI_SCANNING_ENABLED, passiveAiScanningEnabled);
        store.setString(KEY_AI_PROVIDER_TYPE, aiProviderType.name());
        store.setString(KEY_AI_BASE_URL, aiBaseUrl == null ? "" : aiBaseUrl);
        store.setString(KEY_AI_API_KEY, aiApiKey == null ? "" : aiApiKey);
        store.setString(KEY_AI_MODEL, aiModel == null ? "" : aiModel);
        store.setString(KEY_AI_TEMPERATURE, Double.toString(aiTemperature));
        store.setInteger(KEY_AI_MAX_TOKENS, aiMaxTokens);
        store.setInteger(KEY_AI_CONNECT_TIMEOUT_MS, aiConnectTimeoutMs);
        store.setInteger(KEY_AI_READ_TIMEOUT_MS, aiReadTimeoutMs);
        store.setString(KEY_AI_MODEL_PROFILES, serializeProfiles(aiModelProfiles));
        store.setString(KEY_AI_SELECTED_PROFILE_ID, aiSelectedProfileId == null ? "" : aiSelectedProfileId);
        store.setString(KEY_PASSIVE_AI_AUTOMATION_POLICY, passiveAiAutomationPolicy.name());
        store.setInteger(KEY_PASSIVE_AI_MAX_CONCURRENCY, passiveAiMaxConcurrency);
        store.setInteger(KEY_PASSIVE_AI_PER_HOST_CONCURRENCY, passiveAiPerHostConcurrency);
        store.setInteger(KEY_PASSIVE_AI_DEDUPE_WINDOW_SEC, passiveAiDedupeWindowSec);
        store.setInteger(KEY_PASSIVE_AI_RESCAN_INTERVAL_MIN, passiveAiRescanIntervalMin);
        store.setInteger(KEY_PASSIVE_AI_MAX_ANALYSES_PER_ENDPOINT, passiveAiMaxAnalysesPerEndpoint);
        store.setBoolean(KEY_PASSIVE_AI_SYNC_ISSUES, passiveAiSyncIssues);
        store.setBoolean(KEY_PASSIVE_AI_REQUIRE_APPROVAL, passiveAiRequireApproval);
        store.setBoolean(KEY_PASSIVE_AI_KEEP_RAW_REASONING, passiveAiKeepRawReasoning);
        store.setBoolean(KEY_PASSIVE_AI_RIGOROUS_MODE, passiveAiRigorousMode);
        store.setString(KEY_AI_DAILY_TOKEN_USAGE, serializeDailyTokenUsage(aiDailyTokenUsage));
        store.setString(KEY_AI_DAILY_PROFILE_TOKEN_USAGE, serializeDailyProfileTokenUsage(aiDailyProfileTokenUsage));
        persistTokenToFile();
    }

    public synchronized void rotateAuthToken()
    {
        authToken = generateToken();
        save();
    }

    public AccessLevel getDefaultAccessLevel()
    {
        return defaultAccessLevel;
    }

    public synchronized void setDefaultAccessLevel(AccessLevel defaultAccessLevel)
    {
        this.defaultAccessLevel = defaultAccessLevel;
        save();
    }

    public boolean isRequireOperatorConfirm()
    {
        return requireOperatorConfirm;
    }

    public synchronized void setRequireOperatorConfirm(boolean requireOperatorConfirm)
    {
        this.requireOperatorConfirm = requireOperatorConfirm;
        save();
    }

    public boolean isRequireActiveConfirm()
    {
        return requireActiveConfirm;
    }

    public synchronized void setRequireActiveConfirm(boolean requireActiveConfirm)
    {
        this.requireActiveConfirm = requireActiveConfirm;
        save();
    }

    public String getAuthToken()
    {
        return authToken;
    }

    public synchronized void setAuthToken(String authToken)
    {
        this.authToken = normalizeToken(authToken);
        if (this.authToken == null)
        {
            this.authToken = generateToken();
        }
        save();
    }

    public synchronized void configureExternalStateDirectory(Path externalStateDirectory)
    {
        this.externalStateDirectory = externalStateDirectory;
        String fileToken = readTokenFromFile();
        if (fileToken != null)
        {
            authToken = fileToken;
            save();
            return;
        }
        persistTokenToFile();
    }

    public String getAllowedHosts()
    {
        return allowedHosts;
    }

    public synchronized void setAllowedHosts(String allowedHosts)
    {
        this.allowedHosts = allowedHosts == null ? "" : allowedHosts.trim();
        save();
    }

    public boolean isBlockProductionScans()
    {
        return blockProductionScans;
    }

    public synchronized void setBlockProductionScans(boolean blockProductionScans)
    {
        this.blockProductionScans = blockProductionScans;
        save();
    }

    public String getProductionHostPatterns()
    {
        return productionHostPatterns;
    }

    public synchronized void setProductionHostPatterns(String productionHostPatterns)
    {
        this.productionHostPatterns = productionHostPatterns == null ? "" : productionHostPatterns.trim();
        save();
    }

    public int getHttpTimeoutMs()
    {
        return httpTimeoutMs;
    }

    public synchronized void setHttpTimeoutMs(int httpTimeoutMs)
    {
        this.httpTimeoutMs = Math.max(1000, httpTimeoutMs);
        save();
    }

    public int getHistoryCacheTtlMs()
    {
        return historyCacheTtlMs;
    }

    public synchronized void setHistoryCacheTtlMs(int historyCacheTtlMs)
    {
        this.historyCacheTtlMs = Math.max(0, historyCacheTtlMs);
        save();
    }

    public int getHistoryMaxEntries()
    {
        return historyMaxEntries;
    }

    public synchronized void setHistoryMaxEntries(int historyMaxEntries)
    {
        this.historyMaxEntries = Math.max(100, historyMaxEntries);
        save();
    }

    public int getReplayRetryCount()
    {
        return replayRetryCount;
    }

    public synchronized void setReplayRetryCount(int replayRetryCount)
    {
        this.replayRetryCount = Math.max(0, replayRetryCount);
        save();
    }

    public String getIndexDbDirectory()
    {
        return indexDbDirectory;
    }

    public synchronized void setIndexDbDirectory(String indexDbDirectory)
    {
        this.indexDbDirectory = indexDbDirectory == null ? "" : indexDbDirectory.trim();
        save();
    }

    public String getBindHost()
    {
        return bindHost;
    }

    public synchronized void setBindHost(String bindHost)
    {
        this.bindHost = PluginConfig.normalizeBindHost(bindHost);
        save();
    }

    public String getRemoteClientAllowlist()
    {
        return remoteClientAllowlist;
    }

    public synchronized void setRemoteClientAllowlist(String remoteClientAllowlist)
    {
        this.remoteClientAllowlist = remoteClientAllowlist == null ? "" : remoteClientAllowlist.trim();
        save();
    }

    public boolean isPassiveAiScanningEnabled()
    {
        return passiveAiScanningEnabled;
    }

    public synchronized void setPassiveAiScanningEnabled(boolean passiveAiScanningEnabled)
    {
        this.passiveAiScanningEnabled = passiveAiScanningEnabled;
        save();
    }

    public AiProviderType getAiProviderType()
    {
        return aiProviderType;
    }

    public synchronized void setAiProviderType(AiProviderType aiProviderType)
    {
        this.aiProviderType = aiProviderType == null ? AiProviderType.OPENAI_COMPATIBLE : aiProviderType;
        save();
    }

    public String getAiBaseUrl()
    {
        return aiBaseUrl;
    }

    public synchronized void setAiBaseUrl(String aiBaseUrl)
    {
        this.aiBaseUrl = aiBaseUrl == null ? "" : aiBaseUrl.trim();
        save();
    }

    public String getAiApiKey()
    {
        return aiApiKey;
    }

    public synchronized void setAiApiKey(String aiApiKey)
    {
        this.aiApiKey = aiApiKey == null ? "" : aiApiKey.trim();
        save();
    }

    public String getAiModel()
    {
        return aiModel;
    }

    public synchronized void setAiModel(String aiModel)
    {
        this.aiModel = aiModel == null ? "" : aiModel.trim();
        save();
    }

    public double getAiTemperature()
    {
        return aiTemperature;
    }

    public synchronized void setAiTemperature(double aiTemperature)
    {
        this.aiTemperature = Math.max(0.0d, Math.min(2.0d, aiTemperature));
        save();
    }

    public int getAiMaxTokens()
    {
        return aiMaxTokens;
    }

    public synchronized void setAiMaxTokens(int aiMaxTokens)
    {
        this.aiMaxTokens = Math.max(128, aiMaxTokens);
        save();
    }

    public int getAiConnectTimeoutMs()
    {
        return aiConnectTimeoutMs;
    }

    public synchronized void setAiConnectTimeoutMs(int aiConnectTimeoutMs)
    {
        this.aiConnectTimeoutMs = Math.max(1000, aiConnectTimeoutMs);
        save();
    }

    public int getAiReadTimeoutMs()
    {
        return aiReadTimeoutMs;
    }

    public synchronized void setAiReadTimeoutMs(int aiReadTimeoutMs)
    {
        this.aiReadTimeoutMs = Math.max(1000, aiReadTimeoutMs);
        save();
    }

    public synchronized List<AiModelProfile> getAiModelProfiles()
    {
        return cloneProfiles(aiModelProfiles);
    }

    public synchronized String getAiSelectedProfileId()
    {
        return aiSelectedProfileId;
    }

    public synchronized void saveAiModelProfile(AiModelProfile profile)
    {
        if (profile == null)
        {
            return;
        }
        String id = emptyToNull(profile.getId());
        if (id == null)
        {
            id = UUID.randomUUID().toString();
            profile.setId(id);
        }
        String name = emptyToNull(profile.getName());
        profile.setName(name == null ? profile.getModel() : name);

        List<AiModelProfile> updated = new ArrayList<>();
        boolean replaced = false;
        for (AiModelProfile existing : aiModelProfiles)
        {
            if (id.equals(existing.getId()))
            {
                updated.add(cloneProfile(profile));
                replaced = true;
            }
            else
            {
                updated.add(cloneProfile(existing));
            }
        }
        if (!replaced)
        {
            updated.add(cloneProfile(profile));
        }
        aiModelProfiles = updated;
        aiSelectedProfileId = id;
        applyProfile(profile);
        save();
    }

    public synchronized void deleteAiModelProfile(String profileId)
    {
        if (emptyToNull(profileId) == null)
        {
            return;
        }
        List<AiModelProfile> updated = new ArrayList<>();
        for (AiModelProfile existing : aiModelProfiles)
        {
            if (!profileId.equals(existing.getId()))
            {
                updated.add(cloneProfile(existing));
            }
        }
        aiModelProfiles = updated;
        if (profileId.equals(aiSelectedProfileId))
        {
            aiSelectedProfileId = null;
        }
        save();
    }

    public synchronized AiModelProfile selectAiModelProfile(String profileId)
    {
        if (emptyToNull(profileId) == null)
        {
            aiSelectedProfileId = null;
            save();
            return null;
        }
        for (AiModelProfile profile : aiModelProfiles)
        {
            if (profileId.equals(profile.getId()))
            {
                aiSelectedProfileId = profileId;
                applyProfile(profile);
                save();
                return cloneProfile(profile);
            }
        }
        return null;
    }

    public PassiveAiAutomationPolicy getPassiveAiAutomationPolicy()
    {
        return passiveAiAutomationPolicy;
    }

    public synchronized void setPassiveAiAutomationPolicy(PassiveAiAutomationPolicy passiveAiAutomationPolicy)
    {
        this.passiveAiAutomationPolicy = passiveAiAutomationPolicy == null
            ? PassiveAiAutomationPolicy.LOW_RISK_AUTO_WITH_APPROVAL
            : passiveAiAutomationPolicy;
        save();
    }

    public int getPassiveAiMaxConcurrency()
    {
        return passiveAiMaxConcurrency;
    }

    public synchronized void setPassiveAiMaxConcurrency(int passiveAiMaxConcurrency)
    {
        this.passiveAiMaxConcurrency = Math.max(1, passiveAiMaxConcurrency);
        save();
    }

    public int getPassiveAiPerHostConcurrency()
    {
        return passiveAiPerHostConcurrency;
    }

    public synchronized void setPassiveAiPerHostConcurrency(int passiveAiPerHostConcurrency)
    {
        this.passiveAiPerHostConcurrency = Math.max(1, passiveAiPerHostConcurrency);
        save();
    }

    public int getPassiveAiDedupeWindowSec()
    {
        return passiveAiDedupeWindowSec;
    }

    public synchronized void setPassiveAiDedupeWindowSec(int passiveAiDedupeWindowSec)
    {
        this.passiveAiDedupeWindowSec = Math.max(10, passiveAiDedupeWindowSec);
        save();
    }

    public int getPassiveAiRescanIntervalMin()
    {
        return passiveAiRescanIntervalMin;
    }

    public synchronized void setPassiveAiRescanIntervalMin(int passiveAiRescanIntervalMin)
    {
        this.passiveAiRescanIntervalMin = Math.max(1, passiveAiRescanIntervalMin);
        save();
    }

    public int getPassiveAiMaxAnalysesPerEndpoint()
    {
        return passiveAiMaxAnalysesPerEndpoint;
    }

    public synchronized void setPassiveAiMaxAnalysesPerEndpoint(int passiveAiMaxAnalysesPerEndpoint)
    {
        this.passiveAiMaxAnalysesPerEndpoint = Math.max(1, passiveAiMaxAnalysesPerEndpoint);
        save();
    }

    public boolean isPassiveAiSyncIssues()
    {
        return passiveAiSyncIssues;
    }

    public synchronized void setPassiveAiSyncIssues(boolean passiveAiSyncIssues)
    {
        this.passiveAiSyncIssues = passiveAiSyncIssues;
        save();
    }

    public boolean isPassiveAiRequireApproval()
    {
        return passiveAiRequireApproval;
    }

    public synchronized void setPassiveAiRequireApproval(boolean passiveAiRequireApproval)
    {
        this.passiveAiRequireApproval = passiveAiRequireApproval;
        save();
    }

    public boolean isPassiveAiKeepRawReasoning()
    {
        return passiveAiKeepRawReasoning;
    }

    public synchronized void setPassiveAiKeepRawReasoning(boolean passiveAiKeepRawReasoning)
    {
        this.passiveAiKeepRawReasoning = passiveAiKeepRawReasoning;
        save();
    }

    public boolean isPassiveAiRigorousMode()
    {
        return passiveAiRigorousMode;
    }

    public synchronized void setPassiveAiRigorousMode(boolean passiveAiRigorousMode)
    {
        this.passiveAiRigorousMode = passiveAiRigorousMode;
        save();
    }

    public synchronized void recordAiTokenUsage(long inputTokens, long outputTokens, long totalTokens)
    {
        recordAiTokenUsage(getCurrentAiUsageProfileKey(), getCurrentAiUsageProfileLabel(), inputTokens, outputTokens, totalTokens, 0L);
    }

    public synchronized void recordAiTokenUsage(String profileKey, String profileLabel, long inputTokens, long outputTokens, long totalTokens)
    {
        recordAiTokenUsage(profileKey, profileLabel, inputTokens, outputTokens, totalTokens, 0L);
    }

    public synchronized void recordAiTokenUsage(String profileKey, String profileLabel, long inputTokens, long outputTokens, long totalTokens, long cachedInputTokens)
    {
        String day = LocalDate.now().toString();
        Map<String, Long> usage = aiDailyTokenUsage.computeIfAbsent(day, ignored -> new LinkedHashMap<>());
        usage.put("inputTokens", safeAdd(usage.get("inputTokens"), inputTokens));
        usage.put("outputTokens", safeAdd(usage.get("outputTokens"), outputTokens));
        usage.put("totalTokens", safeAdd(usage.get("totalTokens"), totalTokens));
        usage.put("cachedInputTokens", safeAdd(usage.get("cachedInputTokens"), cachedInputTokens));
        String normalizedProfileKey = emptyToNull(profileKey);
        if (normalizedProfileKey == null)
        {
            normalizedProfileKey = "__current__";
        }
        String normalizedProfileLabel = emptyToNull(profileLabel);
        if (normalizedProfileLabel == null)
        {
            normalizedProfileLabel = normalizedProfileKey;
        }
        Map<String, Map<String, Object>> dailyProfiles = aiDailyProfileTokenUsage.computeIfAbsent(day, ignored -> new LinkedHashMap<>());
        Map<String, Object> profileUsage = dailyProfiles.computeIfAbsent(normalizedProfileKey, ignored -> new LinkedHashMap<>());
        profileUsage.put("profileLabel", normalizedProfileLabel);
        profileUsage.put("inputTokens", safeAdd(longObject(profileUsage.get("inputTokens")), inputTokens));
        profileUsage.put("outputTokens", safeAdd(longObject(profileUsage.get("outputTokens")), outputTokens));
        profileUsage.put("totalTokens", safeAdd(longObject(profileUsage.get("totalTokens")), totalTokens));
        profileUsage.put("cachedInputTokens", safeAdd(longObject(profileUsage.get("cachedInputTokens")), cachedInputTokens));
        trimDailyTokenUsage();
        save();
    }

    public synchronized Map<String, Map<String, Long>> getAiDailyTokenUsage()
    {
        return cloneDailyTokenUsage(aiDailyTokenUsage);
    }

    public synchronized Map<String, Map<String, Map<String, Object>>> getAiDailyProfileTokenUsage()
    {
        return cloneDailyProfileTokenUsage(aiDailyProfileTokenUsage);
    }

    public synchronized String getCurrentAiUsageProfileKey()
    {
        if (emptyToNull(aiSelectedProfileId) != null)
        {
            return aiSelectedProfileId;
        }
        return "__current__:" + aiProviderType.name() + ":" + (emptyToNull(aiModel) == null ? "unknown" : aiModel);
    }

    public synchronized String getCurrentAiUsageProfileLabel()
    {
        if (emptyToNull(aiSelectedProfileId) != null)
        {
            for (AiModelProfile profile : aiModelProfiles)
            {
                if (aiSelectedProfileId.equals(profile.getId()))
                {
                    return emptyToNull(profile.getName()) != null ? profile.getName() : defaultCurrentProfileLabel();
                }
            }
        }
        return defaultCurrentProfileLabel();
    }

    private String generateToken()
    {
        byte[] bytes = new byte[18];
        new SecureRandom().nextBytes(bytes);
        StringBuilder builder = new StringBuilder();
        for (byte b : bytes)
        {
            builder.append(String.format("%02x", b));
        }
        return builder.toString();
    }

    private String normalizeToken(String value)
    {
        if (value == null)
        {
            return null;
        }
        String normalized = value.trim();
        return normalized.isEmpty() ? null : normalized;
    }

    private Path tokenFilePath()
    {
        if (externalStateDirectory == null)
        {
            return null;
        }
        return externalStateDirectory.resolve("burp-mcp-token.txt");
    }

    private void persistTokenToFile()
    {
        Path tokenFile = tokenFilePath();
        if (tokenFile == null || authToken == null || authToken.isBlank())
        {
            return;
        }
        try
        {
            Files.createDirectories(tokenFile.getParent());
            Files.writeString(tokenFile, authToken, StandardCharsets.UTF_8);
        }
        catch (Exception ignored)
        {
        }
    }

    private String readTokenFromFile()
    {
        Path tokenFile = tokenFilePath();
        if (tokenFile == null || !Files.exists(tokenFile))
        {
            return null;
        }
        try
        {
            return normalizeToken(Files.readString(tokenFile, StandardCharsets.UTF_8));
        }
        catch (Exception ignored)
        {
            return null;
        }
    }

    private double parseDouble(String value, double fallback)
    {
        if (value == null)
        {
            return fallback;
        }
        try
        {
            return Double.parseDouble(value.trim());
        }
        catch (RuntimeException e)
        {
            return fallback;
        }
    }

    @SuppressWarnings("unchecked")
    private Map<String, Map<String, Long>> loadDailyTokenUsage(String serialized)
    {
        Map<String, Map<String, Long>> result = new LinkedHashMap<>();
        if (serialized == null || serialized.isBlank())
        {
            return result;
        }
        try
        {
            Object parsed = Jsons.MAPPER.readValue(serialized, Object.class);
            if (!(parsed instanceof Map<?, ?> root))
            {
                return result;
            }
            for (Map.Entry<?, ?> entry : root.entrySet())
            {
                String day = String.valueOf(entry.getKey());
                if (!(entry.getValue() instanceof Map<?, ?> rawUsage))
                {
                    continue;
                }
                Map<String, Long> usage = new LinkedHashMap<>();
                usage.put("inputTokens", longValue(rawUsage.get("inputTokens")));
                usage.put("outputTokens", longValue(rawUsage.get("outputTokens")));
                usage.put("totalTokens", longValue(rawUsage.get("totalTokens")));
                result.put(day, usage);
            }
        }
        catch (Exception ignored)
        {
            return new LinkedHashMap<>();
        }
        return result;
    }

    private String serializeDailyTokenUsage(Map<String, Map<String, Long>> usage)
    {
        try
        {
            return Jsons.MAPPER.writeValueAsString(usage == null ? Map.of() : usage);
        }
        catch (Exception ignored)
        {
            return "{}";
        }
    }

    private Map<String, Map<String, Long>> cloneDailyTokenUsage(Map<String, Map<String, Long>> source)
    {
        Map<String, Map<String, Long>> copy = new LinkedHashMap<>();
        if (source == null)
        {
            return copy;
        }
        for (Map.Entry<String, Map<String, Long>> entry : source.entrySet())
        {
            copy.put(entry.getKey(), new LinkedHashMap<>(entry.getValue()));
        }
        return copy;
    }

    @SuppressWarnings("unchecked")
    private Map<String, Map<String, Map<String, Object>>> loadDailyProfileTokenUsage(String serialized)
    {
        Map<String, Map<String, Map<String, Object>>> result = new LinkedHashMap<>();
        if (serialized == null || serialized.isBlank())
        {
            return result;
        }
        try
        {
            Object parsed = Jsons.MAPPER.readValue(serialized, Object.class);
            if (!(parsed instanceof Map<?, ?> root))
            {
                return result;
            }
            for (Map.Entry<?, ?> dayEntry : root.entrySet())
            {
                String day = String.valueOf(dayEntry.getKey());
                if (!(dayEntry.getValue() instanceof Map<?, ?> rawProfiles))
                {
                    continue;
                }
                Map<String, Map<String, Object>> profiles = new LinkedHashMap<>();
                for (Map.Entry<?, ?> profileEntry : rawProfiles.entrySet())
                {
                    String profileKey = String.valueOf(profileEntry.getKey());
                    if (!(profileEntry.getValue() instanceof Map<?, ?> rawUsage))
                    {
                        continue;
                    }
                    Map<String, Object> usage = new LinkedHashMap<>();
                    Object rawLabel = rawUsage.containsKey("profileLabel") ? rawUsage.get("profileLabel") : profileKey;
                    usage.put("profileLabel", String.valueOf(rawLabel));
                    usage.put("inputTokens", longValue(rawUsage.get("inputTokens")));
                    usage.put("outputTokens", longValue(rawUsage.get("outputTokens")));
                    usage.put("totalTokens", longValue(rawUsage.get("totalTokens")));
                    profiles.put(profileKey, usage);
                }
                result.put(day, profiles);
            }
        }
        catch (Exception ignored)
        {
            return new LinkedHashMap<>();
        }
        return result;
    }

    private String serializeDailyProfileTokenUsage(Map<String, Map<String, Map<String, Object>>> usage)
    {
        try
        {
            return Jsons.MAPPER.writeValueAsString(usage == null ? Map.of() : usage);
        }
        catch (Exception ignored)
        {
            return "{}";
        }
    }

    private Map<String, Map<String, Map<String, Object>>> cloneDailyProfileTokenUsage(Map<String, Map<String, Map<String, Object>>> source)
    {
        Map<String, Map<String, Map<String, Object>>> copy = new LinkedHashMap<>();
        if (source == null)
        {
            return copy;
        }
        for (Map.Entry<String, Map<String, Map<String, Object>>> dayEntry : source.entrySet())
        {
            Map<String, Map<String, Object>> profileCopy = new LinkedHashMap<>();
            for (Map.Entry<String, Map<String, Object>> profileEntry : dayEntry.getValue().entrySet())
            {
                profileCopy.put(profileEntry.getKey(), new LinkedHashMap<>(profileEntry.getValue()));
            }
            copy.put(dayEntry.getKey(), profileCopy);
        }
        return copy;
    }

    private void trimDailyTokenUsage()
    {
        if (aiDailyTokenUsage.size() <= 30 && aiDailyProfileTokenUsage.size() <= 30)
        {
            return;
        }
        List<String> keys = new ArrayList<>(aiDailyTokenUsage.keySet());
        while (keys.size() > 30)
        {
            String oldest = keys.remove(0);
            aiDailyTokenUsage.remove(oldest);
            aiDailyProfileTokenUsage.remove(oldest);
        }
        while (aiDailyProfileTokenUsage.size() > 30)
        {
            String oldest = new ArrayList<>(aiDailyProfileTokenUsage.keySet()).get(0);
            aiDailyProfileTokenUsage.remove(oldest);
        }
    }

    private long longValue(Object value)
    {
        if (value instanceof Number number)
        {
            return Math.max(0L, number.longValue());
        }
        if (value == null)
        {
            return 0L;
        }
        try
        {
            return Math.max(0L, Long.parseLong(String.valueOf(value)));
        }
        catch (RuntimeException e)
        {
            return 0L;
        }
    }

    private long safeAdd(Long current, long delta)
    {
        long base = current == null ? 0L : current;
        return Math.max(0L, base + Math.max(0L, delta));
    }

    private Long longObject(Object value)
    {
        return longValue(value);
    }

    private String defaultCurrentProfileLabel()
    {
        String modelName = emptyToNull(aiModel);
        if (modelName == null)
        {
            modelName = "unknown";
        }
        return "Current settings (" + aiProviderType.name() + " / " + modelName + ")";
    }

    private List<AiModelProfile> loadProfiles(String serialized)
    {
        if (serialized == null || serialized.isBlank())
        {
            return new ArrayList<>();
        }
        try
        {
            List<AiModelProfile> parsed = Jsons.MAPPER.readerForListOf(AiModelProfile.class).readValue(serialized);
            List<AiModelProfile> normalized = new ArrayList<>();
            for (AiModelProfile profile : parsed)
            {
                if (profile == null)
                {
                    continue;
                }
                if (emptyToNull(profile.getId()) == null)
                {
                    profile.setId(UUID.randomUUID().toString());
                }
                if (profile.getProviderType() == null)
                {
                    profile.setProviderType(AiProviderType.OPENAI_COMPATIBLE);
                }
                normalized.add(cloneProfile(profile));
            }
            return normalized;
        }
        catch (Exception ignored)
        {
            return new ArrayList<>();
        }
    }

    private String serializeProfiles(List<AiModelProfile> profiles)
    {
        try
        {
            return Jsons.MAPPER.writeValueAsString(profiles == null ? List.of() : profiles);
        }
        catch (Exception ignored)
        {
            return "[]";
        }
    }

    private void applyProfile(AiModelProfile profile)
    {
        if (profile == null)
        {
            return;
        }
        aiProviderType = profile.getProviderType() == null ? AiProviderType.OPENAI_COMPATIBLE : profile.getProviderType();
        aiBaseUrl = profile.getBaseUrl() == null ? "" : profile.getBaseUrl().trim();
        aiApiKey = profile.getApiKey() == null ? "" : profile.getApiKey().trim();
        aiModel = profile.getModel() == null ? "" : profile.getModel().trim();
        aiTemperature = Math.max(0.0d, Math.min(2.0d, profile.getTemperature()));
        aiMaxTokens = Math.max(128, profile.getMaxTokens());
        aiConnectTimeoutMs = Math.max(1000, profile.getConnectTimeoutMs());
        aiReadTimeoutMs = Math.max(1000, profile.getReadTimeoutMs());
    }

    private List<AiModelProfile> cloneProfiles(List<AiModelProfile> source)
    {
        List<AiModelProfile> copy = new ArrayList<>();
        if (source == null)
        {
            return copy;
        }
        for (AiModelProfile profile : source)
        {
            copy.add(cloneProfile(profile));
        }
        return copy;
    }

    private AiModelProfile cloneProfile(AiModelProfile profile)
    {
        return new AiModelProfile(
            profile.getId(),
            profile.getName(),
            profile.getProviderType(),
            profile.getBaseUrl(),
            profile.getApiKey(),
            profile.getModel(),
            profile.getTemperature(),
            profile.getMaxTokens(),
            profile.getConnectTimeoutMs(),
            profile.getReadTimeoutMs()
        );
    }

    private String emptyToNull(String value)
    {
        if (value == null)
        {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}
