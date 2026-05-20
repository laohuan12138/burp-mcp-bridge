package com.gq.burp.mcp.config;

import burp.api.montoya.persistence.PersistedObject;
import com.gq.burp.mcp.security.AccessLevel;

import java.security.SecureRandom;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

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
}
