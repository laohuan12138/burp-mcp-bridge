package com.gq.burp.mcp.ai;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Compact internal prompt fragments distilled from web-focused skills and references.
 * Sources of methodology include:
 * - OWASP API Security / authorization verification patterns
 * - SQL injection verification heuristics
 * - SSRF / OOB validation practices
 * - file download / path traversal verification patterns
 * - cloud metadata and internal admin surface probing practices
 *
 * This catalog intentionally stores only concise routing and verification guidance,
 * not full external skill bodies or exploit corpus content.
 */
public final class WebPromptCatalog
{
    public record DomainPrompt(
        String domain,
        List<String> riskLabels,
        String goal,
        List<String> thinkingInstructions,
        List<String> safeChecks,
        List<String> approvalChecks,
        List<String> verificationSignals,
        String reportingThreshold
    )
    {
    }

    private final Map<String, DomainPrompt> prompts = new LinkedHashMap<>();

    public WebPromptCatalog()
    {
        register(new DomainPrompt(
            "authorization-idor",
            List.of("authorization-idor"),
            "Detect horizontal/vertical authorization bypass and resource identifier exposure problems.",
            List.of(
                "Compare access to the same resource shape with different identifier values.",
                "Prefer low-noise authorization checks over aggressive enumeration.",
                "Treat tenant or role scoped resources as high-priority authorization surfaces."
            ),
            List.of(
                "Swap one known identifier with another observed example.",
                "Replay the request with optional headers removed and note whether authorization still succeeds.",
                "Toggle the HTTP method only when the endpoint shape suggests method-based control weaknesses."
            ),
            List.of(
                "Large-scale identifier enumeration.",
                "State-changing writes against other users' resources.",
                "Privilege escalation by mutating role or tenant fields at scale."
            ),
            List.of(
                "Different identifier still returns business data successfully.",
                "Reduced-auth replay still returns resource content or success status.",
                "Cross-tenant or cross-user resource access is observable in the response."
            ),
            "Only report when access boundary differences are visible, not merely because an id-like parameter exists."
        ));

        register(new DomainPrompt(
            "sqli-input-validation",
            List.of("sqli-input-validation", "input-validation"),
            "Detect likely SQL injection and related input handling flaws with low-noise probes.",
            List.of(
                "Prefer quote-based and light boolean probes before any aggressive payload family.",
                "Focus on search, filter, sort, keyword and where-like parameters first.",
                "Do not infer SQL injection from parameter naming alone."
            ),
            List.of(
                "Append a single quote or similarly low-impact syntax probe.",
                "Observe database error keywords, parser traces, and obvious boolean response differences.",
                "Use only one probe per request in auto mode."
            ),
            List.of(
                "Time-based blind checks.",
                "UNION-style extraction payloads.",
                "Tamper-heavy payload combinations or multi-parameter spray."
            ),
            List.of(
                "Database-specific error markers such as mysql/postgres/sqlite/ora syntax hints.",
                "Clear true/false behavioural difference.",
                "Delay-based evidence only counts after explicit approval."
            ),
            "Only report when a concrete database or behavioural signal is visible; never report from AI suspicion alone."
        ));

        register(new DomainPrompt(
            "download-path-traversal",
            List.of("download-path-traversal", "file-access"),
            "Detect arbitrary file download, path traversal, and object-key based read exposure.",
            List.of(
                "Focus on filename, path, key, object and export-like parameters.",
                "Treat file/object download endpoints as read-oriented data exposure surfaces.",
                "Prefer safe, single-shot traversal probes over broad brute force."
            ),
            List.of(
                "Replace download-like parameters with a safe file disclosure probe.",
                "Replace path-like parameters with a traversal probe.",
                "Watch for file-stream responses or known marker fragments from system files."
            ),
            List.of(
                "Broad path brute force.",
                "Large object key enumeration.",
                "State-changing upload or overwrite attempts."
            ),
            List.of(
                "File contents such as /etc/passwd or win.ini markers are returned.",
                "A sensitive object body is returned directly.",
                "Export/download succeeds for an object not expected to be readable."
            ),
            "Only report when file content or an unambiguous sensitive object read signal is present."
        ));

        register(new DomainPrompt(
            "ssrf-oob",
            List.of("ssrf-oob", "server-side-fetch"),
            "Detect reflected or blind SSRF style behaviour with verification-first reasoning.",
            List.of(
                "Prioritize callback, redirect, webhook, proxy and fetch-like parameters.",
                "Consider internal/metadata or OOB angles only when parameter semantics support them.",
                "Do not report SSRF without either direct content evidence or collaborator interaction."
            ),
            List.of(
                "Run a single collaborator-backed OOB probe.",
                "Check whether reflected content suggests server-side fetch behaviour.",
                "Treat image or webhook fetch parameters as primary candidates."
            ),
            List.of(
                "Protocol spray or bypass matrices.",
                "Multiple payload encodings for the same parameter.",
                "Aggressive internal network mapping."
            ),
            List.of(
                "Collaborator interaction confirms a server-side callback.",
                "Response directly includes internal address or metadata content.",
                "Cloud metadata keywords appear in a reflected fetch result."
            ),
            "Only report when collaborator interaction or direct internal content evidence is available."
        ));

        register(new DomainPrompt(
            "upload-content-validation",
            List.of("upload-content-validation"),
            "Assess upload and file-processing endpoints for weak validation and unsafe processing paths.",
            List.of(
                "Check file name, mime, content type, path and callback handling.",
                "Prefer analysis and lightweight request variations over weaponized uploads.",
                "Treat parser exploitation as a risk hint, not an automatic action."
            ),
            List.of(
                "Look for weak content-type checks and path handling issues.",
                "Use only lightweight method or header variation when a safe probe is justified.",
                "Document whether callback or post-processing URLs create SSRF opportunities."
            ),
            List.of(
                "Polyglot or parser exploit payloads.",
                "State-changing upload overwrite attempts.",
                "Archive bomb or decompression stress tests."
            ),
            List.of(
                "Unsafe file handling is visible in response or storage path behaviour.",
                "A callback or processing path creates a confirmed server-side fetch condition."
            ),
            "Only report upload findings when validation weakness is observable or another verified domain confirms impact."
        ));

        register(new DomainPrompt(
            "auth-session-role-tenant",
            List.of("auth-session-role-tenant", "authorization"),
            "Assess authentication/session/role/tenant boundaries with low-noise checks.",
            List.of(
                "Focus on bearer, cookie, csrf, role and tenant semantics.",
                "Prefer replay under reduced context before suggesting stronger mutation.",
                "Treat management or admin endpoints as sensitive even without explicit parameters."
            ),
            List.of(
                "Replay with optional and auth-adjacent headers removed where safe.",
                "Toggle method when the endpoint may rely on method-specific enforcement.",
                "Use a known alternate identifier if the endpoint is resource scoped."
            ),
            List.of(
                "Bulk tenant or role enumeration.",
                "Mass privilege escalation mutations.",
                "State-changing role/tenant writes."
            ),
            List.of(
                "Reduced-auth replay still succeeds.",
                "Role or tenant mismatch indicators are absent despite changed context.",
                "An admin or tenant-scoped endpoint remains reachable without expected controls."
            ),
            "Only report when access control behaviour contradicts expected auth/session/tenant boundaries."
        ));

        register(new DomainPrompt(
            "cloud-storage-metadata",
            List.of("cloud-storage-metadata", "cloud-surface"),
            "Assess object storage and metadata-related web surfaces only when cloud indicators are present.",
            List.of(
                "Look for bucket/object/blob/key semantics, signed URLs, storage proxies and metadata fetch patterns.",
                "Treat object reads as primary evidence; metadata exposure is a high-value secondary path.",
                "Do not expand into cloud-specific probing unless the request semantics clearly justify it."
            ),
            List.of(
                "Use download/path probes when object access semantics are present.",
                "Run a single OOB probe on URL/fetch parameters when a storage proxy or fetch endpoint is visible.",
                "Watch for cloud metadata or signed-object content markers."
            ),
            List.of(
                "Large-scale bucket/object enumeration.",
                "Multi-cloud metadata payload matrices.",
                "Signature bypass fuzzing beyond single-shot safe probes."
            ),
            List.of(
                "Sensitive object content is returned.",
                "Metadata content or well-known cloud metadata markers are visible.",
                "A storage resource is readable without expected authorization."
            ),
            "Only report when object or metadata content, or a clear authorization failure, is visible."
        ));

        register(new DomainPrompt(
            "container-internal-admin",
            List.of("container-internal-admin", "internal-admin"),
            "Assess internal admin, actuator and cluster-adjacent web surfaces when clearly exposed through HTTP.",
            List.of(
                "Focus on actuator, swagger, metrics, debug, registry, cluster and health-like paths.",
                "Prioritize unauthenticated reads and lightweight confirmation over deep internal probing.",
                "Use SSRF logic only when a fetch/proxy pattern exists."
            ),
            List.of(
                "Replay safe GET-like requests and note sensitive admin content.",
                "Use a single OOB probe only when the endpoint clearly fetches URLs.",
                "Look for exposed actuator, env, swagger, metrics or debug details."
            ),
            List.of(
                "Aggressive internal network discovery.",
                "Management-plane write operations.",
                "Wide probing against cluster or registry endpoints."
            ),
            List.of(
                "Unauthenticated internal admin content is returned.",
                "Sensitive config/metrics/swagger/actuator data is exposed.",
                "A fetch-style parameter confirms internal callback behaviour."
            ),
            "Only report when internal admin content or a confirmed internal fetch signal is present."
        ));
    }

    public DomainPrompt get(String domain)
    {
        return prompts.get(domain);
    }

    public List<String> knownDomains()
    {
        return List.copyOf(prompts.keySet());
    }

    private void register(DomainPrompt prompt)
    {
        prompts.put(prompt.domain(), prompt);
    }
}
