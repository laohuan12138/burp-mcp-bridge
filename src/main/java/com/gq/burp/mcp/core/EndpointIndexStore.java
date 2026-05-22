package com.gq.burp.mcp.core;

import com.fasterxml.jackson.core.type.TypeReference;
import com.gq.burp.mcp.model.EndpointAggregate;
import com.gq.burp.mcp.model.EndpointFingerprint;
import com.gq.burp.mcp.model.HistoryEntry;
import com.gq.burp.mcp.model.ParamDescriptor;
import com.gq.burp.mcp.model.ResponseDescriptor;
import com.gq.burp.mcp.util.Jsons;

import java.net.URISyntaxException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public class EndpointIndexStore
{
    private static final String TABLE_SQL = """
        CREATE TABLE IF NOT EXISTS endpoint_index (
            fingerprint_id TEXT PRIMARY KEY,
            method TEXT NOT NULL,
            normalized_path TEXT NOT NULL,
            param_schema_hash TEXT,
            content_type TEXT,
            auth_context TEXT,
            seen_hosts_json TEXT,
            status_codes_json TEXT,
            params_json TEXT,
            response_json TEXT,
            sample_requests_json TEXT,
            endpoint_count INTEGER NOT NULL,
            first_seen_epoch_ms INTEGER,
            last_seen_epoch_ms INTEGER,
            searchable_text TEXT,
            updated_at_epoch_ms INTEGER NOT NULL
        )
        """;
    private static final String META_SQL = """
        CREATE TABLE IF NOT EXISTS index_meta (
            meta_key TEXT PRIMARY KEY,
            meta_value TEXT
        )
        """;

    private final Path dbPath;
    private final String jdbcUrl;
    private final String extensionFilename;
    private final String overrideDirectory;

    public EndpointIndexStore(Class<?> anchorClass, String extensionFilename, String overrideDirectory)
    {
        ensureDriverLoaded();
        this.extensionFilename = extensionFilename == null ? "" : extensionFilename.trim();
        this.overrideDirectory = overrideDirectory == null ? "" : overrideDirectory.trim();
        this.dbPath = resolveDatabasePath(anchorClass);
        this.jdbcUrl = "jdbc:sqlite:" + dbPath.toAbsolutePath();
        initialize();
    }

    public synchronized void replaceAll(Map<String, EndpointAggregate> endpointMap)
    {
        replaceAll(endpointMap, "", 0, "");
    }

    public synchronized void replaceAll(
        Map<String, EndpointAggregate> endpointMap,
        String historySignature,
        int historySize,
        String lastHistoryId
    )
    {
        initialize();
        try (Connection connection = openConnection())
        {
            connection.setAutoCommit(false);
            try (Statement statement = connection.createStatement())
            {
                statement.executeUpdate("DELETE FROM endpoint_index");
            }

            String sql = """
                INSERT INTO endpoint_index (
                    fingerprint_id, method, normalized_path, param_schema_hash, content_type, auth_context,
                    seen_hosts_json, status_codes_json, params_json, response_json, sample_requests_json,
                    endpoint_count, first_seen_epoch_ms, last_seen_epoch_ms, searchable_text, updated_at_epoch_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """;
            long now = System.currentTimeMillis();
            try (PreparedStatement statement = connection.prepareStatement(sql))
            {
                for (Map.Entry<String, EndpointAggregate> entry : endpointMap.entrySet())
                {
                    EndpointAggregate aggregate = entry.getValue();
                    statement.setString(1, entry.getKey());
                    statement.setString(2, aggregate.getFingerprint().getMethod());
                    statement.setString(3, aggregate.getFingerprint().getNormalizedPath());
                    statement.setString(4, aggregate.getFingerprint().getParamSchemaHash());
                    statement.setString(5, aggregate.getFingerprint().getContentType());
                    statement.setString(6, aggregate.getFingerprint().getAuthContext());
                    statement.setString(7, toJson(aggregate.getSeenHosts()));
                    statement.setString(8, toJson(aggregate.getStatusCodes()));
                    statement.setString(9, toJson(aggregate.getParams().values()));
                    statement.setString(10, toJson(aggregate.getResponseShape()));
                    statement.setString(11, toJson(aggregate.getSampleRequests()));
                    statement.setInt(12, aggregate.getCount());
                    setEpochMs(statement, 13, aggregate.getFirstSeen());
                    setEpochMs(statement, 14, aggregate.getLastSeen());
                    statement.setString(15, buildSearchableText(aggregate));
                    statement.setLong(16, now);
                    statement.addBatch();
                }
                statement.executeBatch();
            }
            saveMeta(connection, historySignature, historySize, lastHistoryId);
            connection.commit();
        }
        catch (SQLException e)
        {
            throw new IllegalStateException("Unable to persist endpoint index database", e);
        }
    }

    public synchronized void upsertAggregates(
        Map<String, EndpointAggregate> changedAggregates,
        String historySignature,
        int historySize,
        String lastHistoryId
    )
    {
        initialize();
        if (changedAggregates.isEmpty())
        {
            try (Connection connection = openConnection())
            {
                connection.setAutoCommit(false);
                saveMeta(connection, historySignature, historySize, lastHistoryId);
                connection.commit();
                return;
            }
            catch (SQLException e)
            {
                throw new IllegalStateException("Unable to update endpoint index metadata", e);
            }
        }

        String sql = """
            INSERT INTO endpoint_index (
                fingerprint_id, method, normalized_path, param_schema_hash, content_type, auth_context,
                seen_hosts_json, status_codes_json, params_json, response_json, sample_requests_json,
                endpoint_count, first_seen_epoch_ms, last_seen_epoch_ms, searchable_text, updated_at_epoch_ms
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(fingerprint_id) DO UPDATE SET
                method = excluded.method,
                normalized_path = excluded.normalized_path,
                param_schema_hash = excluded.param_schema_hash,
                content_type = excluded.content_type,
                auth_context = excluded.auth_context,
                seen_hosts_json = excluded.seen_hosts_json,
                status_codes_json = excluded.status_codes_json,
                params_json = excluded.params_json,
                response_json = excluded.response_json,
                sample_requests_json = excluded.sample_requests_json,
                endpoint_count = excluded.endpoint_count,
                first_seen_epoch_ms = excluded.first_seen_epoch_ms,
                last_seen_epoch_ms = excluded.last_seen_epoch_ms,
                searchable_text = excluded.searchable_text,
                updated_at_epoch_ms = excluded.updated_at_epoch_ms
            """;

        try (Connection connection = openConnection();
             PreparedStatement statement = connection.prepareStatement(sql))
        {
            connection.setAutoCommit(false);
            long now = System.currentTimeMillis();
            for (Map.Entry<String, EndpointAggregate> entry : changedAggregates.entrySet())
            {
                bindAggregate(statement, entry.getKey(), entry.getValue(), now);
                statement.addBatch();
            }
            statement.executeBatch();
            saveMeta(connection, historySignature, historySize, lastHistoryId);
            connection.commit();
        }
        catch (SQLException e)
        {
            throw new IllegalStateException("Unable to incrementally persist endpoint index database", e);
        }
    }

    public synchronized void clear()
    {
        initialize();
        try (Connection connection = openConnection();
             Statement statement = connection.createStatement())
        {
            connection.setAutoCommit(false);
            statement.executeUpdate("DELETE FROM endpoint_index");
            statement.executeUpdate("DELETE FROM index_meta");
            connection.commit();
        }
        catch (SQLException e)
        {
            throw new IllegalStateException("Unable to clear endpoint index database", e);
        }
    }

    public synchronized EndpointIndexSnapshot loadSnapshot()
    {
        initialize();
        try (Connection connection = openConnection();
             Statement statement = connection.createStatement();
             ResultSet resultSet = statement.executeQuery("SELECT * FROM endpoint_index"))
        {
            Map<String, EndpointAggregate> endpointMap = new LinkedHashMap<>();
            while (resultSet.next())
            {
                EndpointAggregate aggregate = hydrateAggregate(resultSet);
                endpointMap.put(resultSet.getString("fingerprint_id"), aggregate);
            }

            Map<String, String> meta = loadMeta(connection);
            return new EndpointIndexSnapshot(
                Collections.unmodifiableMap(endpointMap),
                meta.getOrDefault("history_signature", ""),
                parseInt(meta.get("history_size")),
                meta.getOrDefault("last_history_id", "")
            );
        }
        catch (SQLException e)
        {
            throw new IllegalStateException("Unable to load endpoint index snapshot", e);
        }
    }

    public synchronized List<Map<String, Object>> search(String query, int limit)
    {
        initialize();
        int boundedLimit = Math.max(1, Math.min(200, limit));
        String normalizedQuery = query == null ? "" : query.trim();
        String sql = normalizedQuery.isEmpty()
            ? """
                SELECT * FROM endpoint_index
                ORDER BY last_seen_epoch_ms DESC, normalized_path ASC
                LIMIT ?
                """
            : """
                SELECT * FROM endpoint_index
                WHERE searchable_text LIKE ?
                   OR normalized_path LIKE ?
                   OR method LIKE ?
                   OR auth_context LIKE ?
                ORDER BY last_seen_epoch_ms DESC, endpoint_count DESC, normalized_path ASC
                LIMIT ?
                """;

        try (Connection connection = openConnection();
             PreparedStatement statement = connection.prepareStatement(sql))
        {
            if (normalizedQuery.isEmpty())
            {
                statement.setInt(1, boundedLimit);
            }
            else
            {
                String like = "%" + normalizedQuery.toLowerCase() + "%";
                statement.setString(1, like);
                statement.setString(2, like);
                statement.setString(3, like);
                statement.setString(4, like);
                statement.setInt(5, boundedLimit);
            }

            try (ResultSet resultSet = statement.executeQuery())
            {
                List<Map<String, Object>> results = new ArrayList<>();
                while (resultSet.next())
                {
                    Map<String, Object> row = new LinkedHashMap<>();
                    row.put("fingerprintId", resultSet.getString("fingerprint_id"));
                    row.put("method", resultSet.getString("method"));
                    row.put("normalizedPath", resultSet.getString("normalized_path"));
                    row.put("paramSchemaHash", resultSet.getString("param_schema_hash"));
                    row.put("contentType", resultSet.getString("content_type"));
                    row.put("authContext", resultSet.getString("auth_context"));
                    row.put("count", resultSet.getInt("endpoint_count"));
                    row.put("firstSeenEpochMs", resultSet.getLong("first_seen_epoch_ms"));
                    row.put("lastSeenEpochMs", resultSet.getLong("last_seen_epoch_ms"));
                    row.put("seenHosts", fromJson(resultSet.getString("seen_hosts_json")));
                    row.put("statusCodes", fromJson(resultSet.getString("status_codes_json")));
                    row.put("params", sanitizeParamsForDisplay(fromJson(resultSet.getString("params_json"))));
                    row.put("responseShape", fromJson(resultSet.getString("response_json")));
                    results.add(row);
                }
                return results;
            }
        }
        catch (SQLException e)
        {
            throw new IllegalStateException("Unable to search endpoint index database", e);
        }
    }

    public synchronized Map<String, Object> status()
    {
        initialize();
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("type", "sqlite");
        payload.put("path", dbPath.toAbsolutePath().toString());
        payload.put("exists", Files.exists(dbPath));
        payload.put("rows", rowCount());
        payload.put("sizeBytes", fileSize());
        payload.put("jarDirectory", dbPath.toAbsolutePath().getParent().toString());
        payload.put("extensionFilename", extensionFilename);
        payload.put("overrideDirectory", overrideDirectory);
        Map<String, String> meta = loadMetaSafely();
        payload.put("historySize", parseInt(meta.get("history_size")));
        payload.put("lastHistoryId", meta.getOrDefault("last_history_id", ""));
        return payload;
    }

    public Path dbPath()
    {
        return dbPath;
    }

    private void initialize()
    {
        try
        {
            Files.createDirectories(dbPath.toAbsolutePath().getParent());
            try (Connection connection = openConnection();
                Statement statement = connection.createStatement())
            {
                statement.executeUpdate(TABLE_SQL);
                statement.executeUpdate(META_SQL);
            }
        }
        catch (Exception e)
        {
            throw new IllegalStateException("Unable to initialize endpoint index database at " + dbPath, e);
        }
    }

    private Connection openConnection() throws SQLException
    {
        return DriverManager.getConnection(jdbcUrl);
    }

    private void ensureDriverLoaded()
    {
        try
        {
            Class.forName("org.sqlite.JDBC");
        }
        catch (ClassNotFoundException e)
        {
            throw new IllegalStateException("SQLite JDBC driver is not available inside the Burp extension jar", e);
        }
    }

    private long rowCount()
    {
        try (Connection connection = openConnection();
             Statement statement = connection.createStatement();
             ResultSet resultSet = statement.executeQuery("SELECT COUNT(*) FROM endpoint_index"))
        {
            return resultSet.next() ? resultSet.getLong(1) : 0L;
        }
        catch (SQLException e)
        {
            return -1L;
        }
    }

    private void bindAggregate(PreparedStatement statement, String fingerprintId, EndpointAggregate aggregate, long now) throws SQLException
    {
        statement.setString(1, fingerprintId);
        statement.setString(2, aggregate.getFingerprint().getMethod());
        statement.setString(3, aggregate.getFingerprint().getNormalizedPath());
        statement.setString(4, aggregate.getFingerprint().getParamSchemaHash());
        statement.setString(5, aggregate.getFingerprint().getContentType());
        statement.setString(6, aggregate.getFingerprint().getAuthContext());
        statement.setString(7, toJson(aggregate.getSeenHosts()));
        statement.setString(8, toJson(aggregate.getStatusCodes()));
        statement.setString(9, toJson(aggregate.getParams().values()));
        statement.setString(10, toJson(aggregate.getResponseShape()));
        statement.setString(11, toJson(aggregate.getSampleRequests()));
        statement.setInt(12, aggregate.getCount());
        setEpochMs(statement, 13, aggregate.getFirstSeen());
        setEpochMs(statement, 14, aggregate.getLastSeen());
        statement.setString(15, buildSearchableText(aggregate));
        statement.setLong(16, now);
    }

    private void saveMeta(Connection connection, String historySignature, int historySize, String lastHistoryId) throws SQLException
    {
        upsertMeta(connection, "history_signature", historySignature == null ? "" : historySignature);
        upsertMeta(connection, "history_size", String.valueOf(Math.max(0, historySize)));
        upsertMeta(connection, "last_history_id", lastHistoryId == null ? "" : lastHistoryId);
    }

    private void upsertMeta(Connection connection, String key, String value) throws SQLException
    {
        try (PreparedStatement statement = connection.prepareStatement(
            """
            INSERT INTO index_meta (meta_key, meta_value) VALUES (?, ?)
            ON CONFLICT(meta_key) DO UPDATE SET meta_value = excluded.meta_value
            """
        ))
        {
            statement.setString(1, key);
            statement.setString(2, value);
            statement.executeUpdate();
        }
    }

    private Map<String, String> loadMeta(Connection connection) throws SQLException
    {
        Map<String, String> payload = new LinkedHashMap<>();
        try (Statement statement = connection.createStatement();
             ResultSet resultSet = statement.executeQuery("SELECT meta_key, meta_value FROM index_meta"))
        {
            while (resultSet.next())
            {
                payload.put(resultSet.getString("meta_key"), resultSet.getString("meta_value"));
            }
        }
        return payload;
    }

    private Map<String, String> loadMetaSafely()
    {
        try (Connection connection = openConnection())
        {
            return loadMeta(connection);
        }
        catch (SQLException e)
        {
            return Map.of();
        }
    }

    private long fileSize()
    {
        try
        {
            return Files.exists(dbPath) ? Files.size(dbPath) : 0L;
        }
        catch (Exception e)
        {
            return -1L;
        }
    }

    private void setEpochMs(PreparedStatement statement, int index, Instant instant) throws SQLException
    {
        if (instant == null)
        {
            statement.setNull(index, Types.BIGINT);
            return;
        }
        statement.setLong(index, instant.toEpochMilli());
    }

    private String buildSearchableText(EndpointAggregate aggregate)
    {
        StringBuilder builder = new StringBuilder();
        append(builder, aggregate.getFingerprint().getMethod());
        append(builder, aggregate.getFingerprint().getNormalizedPath());
        append(builder, aggregate.getFingerprint().getAuthContext());
        append(builder, aggregate.getFingerprint().getContentType());
        for (String host : aggregate.getSeenHosts())
        {
            append(builder, host);
        }
        for (ParamDescriptor descriptor : aggregate.getParams().values())
        {
            append(builder, descriptor.getName());
            append(builder, descriptor.getLocation());
            append(builder, descriptor.getValueType());
            for (String example : descriptor.getExamples())
            {
                append(builder, example);
            }
        }
        ResponseDescriptor responseShape = aggregate.getResponseShape();
        if (responseShape != null)
        {
            append(builder, responseShape.getContentType());
            append(builder, responseShape.getSchemaSummary());
            append(builder, responseShape.getErrorSignature());
            for (String path : responseShape.getKeyPaths())
            {
                append(builder, path);
            }
        }
        return builder.toString().toLowerCase();
    }

    private void append(StringBuilder builder, String value)
    {
        if (value == null || value.isBlank())
        {
            return;
        }
        if (builder.length() > 0)
        {
            builder.append(' ');
        }
        builder.append(value);
    }

    private Object sanitizeParamsForDisplay(Object params)
    {
        if (!(params instanceof List<?> list))
        {
            return params;
        }
        List<Map<String, Object>> sanitized = new ArrayList<>();
        int fallbackIndex = 1;
        for (Object item : list)
        {
            if (!(item instanceof Map<?, ?> source))
            {
                continue;
            }
            Map<String, Object> row = new LinkedHashMap<>();
            String fallback = "param" + fallbackIndex++;
            row.put("name", sanitizeDisplayName(stringValue(source, "name", ""), fallback));
            row.put("location", stringValue(source, "location", ""));
            row.put("valueType", stringValue(source, "valueType", "string"));
            row.put("sensitive", Boolean.parseBoolean(stringValue(source, "sensitive", "false")));
            Object examples = source.get("examples");
            row.put("examples", examples instanceof List<?> ? examples : Collections.emptyList());
            sanitized.add(row);
        }
        return sanitized;
    }

    private String sanitizeDisplayName(String rawName, String fallback)
    {
        if (rawName == null)
        {
            return fallback;
        }
        String trimmed = rawName.trim();
        if (trimmed.isBlank())
        {
            return fallback;
        }
        StringBuilder cleaned = new StringBuilder();
        int readableCount = 0;
        for (int index = 0; index < trimmed.length(); index++)
        {
            char current = trimmed.charAt(index);
            if (Character.isISOControl(current))
            {
                continue;
            }
            if (isReadableDisplayChar(current))
            {
                cleaned.append(current);
                readableCount++;
            }
        }

        String candidate = cleaned.toString().trim();
        if (candidate.isBlank())
        {
            return fallback;
        }
        if (readableCount < Math.max(2, trimmed.length() / 3))
        {
            return fallback;
        }
        return candidate;
    }

    private boolean isReadableDisplayChar(char value)
    {
        return Character.isLetterOrDigit(value)
            || value == '_'
            || value == '-'
            || value == '.'
            || value == '$'
            || value == '['
            || value == ']';
    }

    private String toJson(Object value)
    {
        try
        {
            return Jsons.MAPPER.writeValueAsString(value);
        }
        catch (Exception e)
        {
            throw new IllegalStateException("Unable to serialize endpoint index record", e);
        }
    }

    private Object fromJson(String value)
    {
        if (value == null || value.isBlank())
        {
            return null;
        }
        try
        {
            return Jsons.MAPPER.readValue(value, new TypeReference<Object>() {});
        }
        catch (Exception e)
        {
            return value;
        }
    }

    private EndpointAggregate hydrateAggregate(ResultSet resultSet) throws SQLException
    {
        EndpointFingerprint fingerprint = new EndpointFingerprint(
            resultSet.getString("method"),
            resultSet.getString("normalized_path"),
            resultSet.getString("param_schema_hash"),
            resultSet.getString("content_type"),
            resultSet.getString("auth_context")
        );
        EndpointAggregate aggregate = new EndpointAggregate(fingerprint);
        aggregate.setCount(resultSet.getInt("endpoint_count"));

        long firstSeen = resultSet.getLong("first_seen_epoch_ms");
        if (!resultSet.wasNull())
        {
            aggregate.setFirstSeen(Instant.ofEpochMilli(firstSeen));
        }
        long lastSeen = resultSet.getLong("last_seen_epoch_ms");
        if (!resultSet.wasNull())
        {
            aggregate.setLastSeen(Instant.ofEpochMilli(lastSeen));
        }

        for (Object host : asList(fromJson(resultSet.getString("seen_hosts_json"))))
        {
            if (host != null)
            {
                aggregate.getSeenHosts().add(String.valueOf(host));
            }
        }

        Object statusCodes = fromJson(resultSet.getString("status_codes_json"));
        if (statusCodes instanceof Map<?, ?> map)
        {
            for (Map.Entry<?, ?> entry : map.entrySet())
            {
                aggregate.getStatusCodes().put(Integer.parseInt(String.valueOf(entry.getKey())), Integer.parseInt(String.valueOf(entry.getValue())));
            }
        }

        Object params = fromJson(resultSet.getString("params_json"));
        if (params instanceof List<?> list)
        {
            for (Object item : list)
            {
                if (!(item instanceof Map<?, ?> map))
                {
                    continue;
                }
                ParamDescriptor descriptor = new ParamDescriptor(
                    stringValue(map, "name", ""),
                    stringValue(map, "location", ""),
                    stringValue(map, "valueType", "string"),
                    Boolean.parseBoolean(stringValue(map, "sensitive", "false"))
                );
                Object examples = map.get("examples");
                if (examples instanceof List<?> exampleList)
                {
                    for (Object example : exampleList)
                    {
                        if (descriptor.getExamples().size() >= 5)
                        {
                            break;
                        }
                        descriptor.getExamples().add(String.valueOf(example));
                    }
                }
                aggregate.getParams().put(descriptor.getLocation() + ":" + descriptor.getName(), descriptor);
            }
        }

        Object response = fromJson(resultSet.getString("response_json"));
        if (response instanceof Map<?, ?> map)
        {
            ResponseDescriptor descriptor = new ResponseDescriptor(
                parseInt(stringValue(map, "statusCode", "0")),
                stringValue(map, "contentType", "")
            );
            descriptor.setSchemaSummary(stringOrNull(mapValue(map, "schemaSummary")));
            descriptor.setErrorSignature(stringOrNull(mapValue(map, "errorSignature")));
            Object keyPaths = map.get("keyPaths");
            if (keyPaths instanceof List<?> keyPathList)
            {
                for (Object keyPath : keyPathList)
                {
                    descriptor.getKeyPaths().add(String.valueOf(keyPath));
                }
            }
            Object piiFlags = map.get("piiFlags");
            if (piiFlags instanceof List<?> piiList)
            {
                for (Object flag : piiList)
                {
                    descriptor.getPiiFlags().add(String.valueOf(flag));
                }
            }
            aggregate.setResponseShape(descriptor);
        }

        Object samples = fromJson(resultSet.getString("sample_requests_json"));
        if (samples instanceof List<?> list)
        {
            for (Object item : list)
            {
                if (!(item instanceof Map<?, ?> map))
                {
                    continue;
                }
                aggregate.getSampleRequests().add(new HistoryEntry(
                    stringValue(map, "id", ""),
                    instantOrNull(mapValue(map, "timestamp")),
                    stringValue(map, "host", ""),
                    stringValue(map, "method", ""),
                    stringValue(map, "url", ""),
                    parseInt(stringValue(map, "statusCode", "0")),
                    stringValue(map, "requestRaw", ""),
                    stringValue(map, "responseRaw", ""),
                    stringValue(map, "mimeType", ""),
                    stringValue(map, "source", "")
                ));
            }
        }
        return aggregate;
    }

    private List<?> asList(Object value)
    {
        return value instanceof List<?> list ? list : List.of();
    }

    private int parseInt(String value)
    {
        if (value == null || value.isBlank())
        {
            return 0;
        }
        try
        {
            return Integer.parseInt(value);
        }
        catch (RuntimeException e)
        {
            return 0;
        }
    }

    private String stringOrNull(Object value)
    {
        if (value == null)
        {
            return null;
        }
        String text = String.valueOf(value);
        return text.isBlank() ? null : text;
    }

    private Instant instantOrNull(Object value)
    {
        if (value == null)
        {
            return null;
        }
        if (value instanceof Number number)
        {
            return Instant.ofEpochMilli(number.longValue());
        }
        String text = String.valueOf(value);
        if (text.isBlank())
        {
            return null;
        }
        try
        {
            return Instant.parse(text);
        }
        catch (RuntimeException ignored)
        {
        }
        try
        {
            return Instant.ofEpochMilli(Long.parseLong(text));
        }
        catch (RuntimeException ignored)
        {
            return null;
        }
    }

    private Object mapValue(Map<?, ?> map, String key)
    {
        return map.get(key);
    }

    private String stringValue(Map<?, ?> map, String key, String fallback)
    {
        Object value = mapValue(map, key);
        return value == null ? fallback : String.valueOf(value);
    }

    private Path resolveDatabasePath(Class<?> anchorClass)
    {
        Path baseDirectory = resolveBaseDirectory(anchorClass);
        return baseDirectory.resolve("burp-mcp-index.sqlite3");
    }

    private Path resolveBaseDirectory(Class<?> anchorClass)
    {
        if (!overrideDirectory.isBlank())
        {
            return Paths.get(overrideDirectory).toAbsolutePath().normalize();
        }
        if (!extensionFilename.isBlank())
        {
            try
            {
                Path path = Paths.get(extensionFilename).toAbsolutePath().normalize();
                if (Files.isDirectory(path))
                {
                    return path;
                }
                Path parent = path.getParent();
                if (parent != null)
                {
                    return parent;
                }
            }
            catch (RuntimeException ignored)
            {
            }
        }
        return resolveCodeSourceDirectory(anchorClass);
    }

    private Path resolveCodeSourceDirectory(Class<?> anchorClass)
    {
        try
        {
            if (anchorClass.getProtectionDomain() != null
                && anchorClass.getProtectionDomain().getCodeSource() != null
                && anchorClass.getProtectionDomain().getCodeSource().getLocation() != null)
            {
                Path location = Paths.get(anchorClass.getProtectionDomain().getCodeSource().getLocation().toURI()).toAbsolutePath();
                if (Files.isRegularFile(location) || location.toString().toLowerCase().endsWith(".jar"))
                {
                    return location.getParent();
                }
                if (Files.isDirectory(location))
                {
                    return location;
                }
            }
        }
        catch (URISyntaxException ignored)
        {
        }
        return Paths.get(System.getProperty("user.dir", ".")).toAbsolutePath();
    }
}
