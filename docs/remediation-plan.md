# mcp-scope remediation plan

This plan covers the audit findings end to end while preserving **zero runtime dependencies** and **Node 20+ support**. It is ordered to reduce immediate security risk first, then establish reliable transport and protocol behavior, then broaden audit coverage and improve the product.

## Goals and constraints

- Keep `package.json` runtime dependencies empty.
- Continue supporting Node 20 and test on the current Node release.
- Verify every current-protocol requirement against the official MCP specification before implementation. The audit identified `2026-07-28` as current, but protocol details and compatibility behavior should be checked against the authoritative text at the start of that work.
- Keep legacy protocol support where it is useful, with explicit version selection and clear behavior.
- Make active operations visible: live scans can execute local commands and contact remote servers.
- Never claim a server, package, or tool is safe merely because a heuristic scan found nothing.
- Mark incompatible wire, baseline, schema, and CLI behavior changes before release.

## Phase 0 — Establish a reliable baseline

**Purpose:** Make later fixes measurable and prevent regressions.

1. Record the current public behavior of the CLI, library API, bundled MCP server, config fixer, and report formats.
2. Run the complete suite on Node 20 and the current Node release. Save test output and identify platform-specific cases, especially Windows process execution.
3. Add a coverage report for transport, config auditing, baselines, scanner rules, fixer, and MCP-server modules. Start with visibility; set thresholds after seeing the baseline.
4. Create a protocol-conformance checklist from the official current specification. For each requirement, record:
   - Required behavior and source citation.
   - Applicable client, server, or both.
   - Test demonstrating compliance.
   - Legacy compatibility behavior, if relevant.
5. Add a shared fixture set for malformed and adversarial JSON-RPC, HTTP, SSE, config, and schema inputs.

**Exit criteria:** A repeatable test matrix, a spec checklist, and a documented baseline for compatibility and coverage.

---

## Phase 1 — Address immediate security risks

### 1. Prevent legacy SSE credential forwarding

- Validate every SSE `endpoint` event after URL resolution.
- Allow only supported HTTP schemes; reject URL userinfo.
- Require same-origin destinations by default.
- If cross-origin compatibility is retained, require an explicit option and do not forward authorization or other sensitive caller headers by default.
- Add tests where an SSE server supplies a cross-origin URL and verify credentials are not sent.

**Acceptance:** No remote endpoint can cause supplied credentials to be posted to an untrusted origin under default settings.

### 2. Make live execution risks explicit and controllable

- Add a clear execution policy for config discovery and live inspection.
- Require an explicit opt-in for executing discovered stdio commands in unattended scans.
- Show the command or URL being contacted, with secret values redacted.
- Offer allowlists for commands, hosts, or server entries.
- Ensure CLI output and MCP tool responses say when a scan executed a process or contacted a remote endpoint.
- Document inherited environment access and the absence of a built-in sandbox.

**Compatibility:** A new safe default can change `--live`, doctor, and MCP-tool behavior. Treat this as a CLI behavior change; document migration flags and provide an explicit option for existing automated workflows.

**Acceptance:** Untrusted config cannot silently trigger command execution in the new safe mode; authorized live scans remain possible.

### 3. Bound untrusted data and validate protocol envelopes

- Add configurable maximum sizes for stdio lines/frames, HTTP response bodies, SSE event data, and retained stderr.
- Validate `Content-Length`, JSON-RPC version, request/response shape, IDs, and notification behavior.
- Require an exact response-ID match. Reject missing or mismatched IDs rather than using the first available message.
- Keep diagnostics bounded and redact sensitive values before reporting errors.
- Add tests for oversized payloads, malformed envelopes, wrong IDs, notifications, and large stderr chunks.

**Acceptance:** Malformed or oversized input fails predictably without unbounded memory growth or misleading success results.

### 4. Add destination and redirect controls to live HTTP probes

- Define a configurable network policy for allowed hosts and private-network access.
- Block loopback, link-local, and cloud metadata destinations by default only where doing so does not silently break intended local workflows; make the policy explicit and configurable.
- Disable redirects by default for probes, or validate every redirect destination against the same policy.
- Cover IPv4, IPv6, URL parsing, redirects, and internal-server allowlisting in tests.
- Document DNS rebinding limitations if the implementation cannot safely pin address resolution through connection establishment.

**Acceptance:** A config-provided URL cannot bypass the configured destination policy through a redirect.

---

## Phase 2 — Correct and modernize MCP transport behavior

### 5. Build current MCP support from a verified conformance checklist

Work on the client and bundled server as separate deliverables, using shared protocol types and fixtures.

**Client work:**
- Implement the current discovery and request flow required by the verified spec.
- Add current per-request metadata and required HTTP headers.
- Validate current result metadata and HTTP/JSON-RPC response forms.
- Implement required header extraction and validation, including `x-mcp-header` behavior if confirmed by the authoritative specification.
- Handle current subscriptions and MRTR behavior where the project claims to support those capabilities.
- Make partial or unsupported capability coverage visible in the resulting report.

**Bundled server work:**
- Implement the current discovery and request flow.
- Validate request metadata and supported operations.
- Return required result metadata.
- Advertise only capabilities and protocol versions it actually implements.
- Reject unsupported versions or operations with appropriate errors rather than silently presenting an older version as current support.

**Compatibility plan:**
- Keep legacy handshake/session support behind explicit protocol-era handling where feasible.
- Do not silently change a request from one protocol era to another based solely on a broad HTTP status code.
- Parse modern JSON-RPC errors and fall back only when the verified compatibility rules permit it.
- Document the default protocol behavior and migration path.

**Breaking-change note:** Default wire behavior for clients and the bundled server may change. Existing integrations that depend on the handshake or session lifecycle need explicit compatibility coverage.

**Acceptance:** Current-spec conformance tests pass for both client and server; legacy behavior has dedicated tests; unsupported features are reported accurately.

### 6. Fix pagination and capability completeness

- Treat cursor presence separately from cursor value so an empty-string cursor remains valid.
- Detect repeated cursors and apply a safe loop guard.
- Report when the page limit is reached and whether the snapshot is incomplete.
- Preserve resource and prompt probe failures in snapshots and reports.
- Suppress only errors confirmed to mean “method unsupported”; surface other failures as incomplete coverage.
- Parallelize independent list requests only after concurrency behavior has tests and bounded request handling.

**Acceptance:** Empty cursors work, loops terminate safely, and a failed capability probe cannot look like a complete scan.

### 7. Add protocol-focused regression tests

Cover:
- Current discovery and per-request metadata.
- Required headers and header/body matching.
- Valid JSON, SSE, and error responses.
- Version and method errors with compatibility behavior.
- Exact response ID matching.
- Empty and repeated cursors.
- Legacy session cleanup and endpoint validation.
- Partial tool/resource/prompt failures.
- Current and legacy bundled-server behavior.

**Acceptance:** Tests prove behavior across supported protocol eras instead of relying on the obsolete version-negotiation test.

---

## Phase 3 — Improve baseline integrity and drift detection

### 8. Version the baseline format and hash complete tool definitions

- Canonicalize complete tool records, including name, title, descriptions, input schema, output schema, annotations, and relevant metadata.
- Include server identity, relevant instructions, and capabilities where the verified spec makes those part of the audit surface.
- Detect duplicate names before building maps.
- Add an explicit format version and deterministic canonicalization rules.
- Continue reading existing baseline files and mark their coverage as legacy.
- Provide a migration command or clear migration output; do not silently reinterpret old hashes as full-definition hashes.
- Add tests for reordering stability and changes to each included field.

**Breaking-change note:** Drift findings will increase because more fields are covered. Existing baselines need a migration or regeneration workflow.

### 9. Make baseline trust and limits clear

- Document that a baseline is only as trustworthy as its storage and review process.
- Add an optional signature or integrity-verification workflow if it can be implemented without runtime dependencies.
- Recommend protected CI review for baseline changes.
- State that unchanged tool definitions cannot prove unchanged runtime behavior.

**Acceptance:** Users can see what a baseline covers, what it misses, and whether an older baseline has reduced coverage.

---

## Phase 4 — Broaden security analysis without overstating certainty

### 10. Scan complete metadata surfaces

- Traverse complete tool, prompt, and resource definitions.
- Include output schemas, annotations, metadata, prompt argument definitions, and other verified fields.
- Report exact JSON paths and the evidence that triggered a rule.
- Keep content retrieval separate from metadata scanning; require explicit opt-in before fetching resource or prompt contents.
- Label regular-expression results as heuristic findings and distinguish “not assessed” from “no findings.”

### 11. Improve secret detection and report redaction

- Recursively inspect known configuration-bearing fields.
- Detect credential-bearing URLs, URL userinfo, common provider tokens, and secrets embedded in nested arguments.
- Add test cases for encoded values and false positives without printing secret values.
- Centralize redaction for Authorization headers, token-like strings, URL credentials, stderr, HTTP error snippets, and live-probe errors.
- Apply redaction before producing terminal, JSON, SARIF, Markdown, and HTML output.

### 12. Clarify scanner scope and findings

- Describe the scanner as metadata and configuration analysis unless source-code or content analysis is actually implemented.
- Report coverage by surface: config, server definition, tools, resources, prompts, schemas, and runtime content.
- Include confidence or rule classification only where it can be supported consistently.
- State that findings do not establish malicious behavior and no findings do not establish safety.

**Acceptance:** Full advertised metadata is inspected, secrets are not exposed through reports, and users can tell what was and was not analyzed.

---

## Phase 5 — Harden configuration auditing and fixing

### 13. Validate config shape before analyzing it

- Validate the root object, server maps, individual entries, `args`, environment variables, headers, and URLs.
- Reject malformed values with a specific validation finding rather than coercing values such as non-string arguments.
- Normalize localhost and IP address handling using URL parsing and covered IPv4/IPv6 cases.
- Improve runner parsing for documented `npx` forms and flags.

### 14. Make fixer changes safe and reviewable

- Stop rewriting remote HTTP URLs to HTTPS automatically without user review.
- Present TLS upgrades as proposed changes, or make application explicit through a flag.
- Explain that HTTPS availability is unverified.
- Write changes through a same-directory temporary file and atomic rename where supported.
- Preserve file mode and existing backup behavior.
- Validate the resulting config before replacing the original.
- Escape all Markdown table cells in fixer output.
- Add failure-injection tests for writes, backups, validation, and replacement.

**Compatibility:** Changing the default URL rewrite behavior affects scripts that expect automatic rewriting. Announce it and provide a clearly named opt-in to retain the old action temporarily.

### 15. Improve package pinning claims

- Label registry “latest” resolution as version pinning, not package verification.
- Show the package and selected version in the proposed change.
- Avoid implying that a pinned version has verified provenance or integrity.
- Consider optional integrity/provenance checks as a separate feature with documented evidence requirements.

**Acceptance:** Fixes are reviewable, writes are resilient, and package version selection does not imply a security guarantee it cannot provide.

---

## Phase 6 — Tighten the bundled MCP server and process lifecycle

### 16. Validate MCP-server tool inputs

- Require exactly one of URL or command for server inspection.
- Reject both/neither rather than silently preferring one field.
- Add required fields, string and array size limits, and appropriate `additionalProperties` behavior.
- Validate again in code, even where JSON Schema describes the constraints.
- Add path-boundary and unexpected-property tests.

**Compatibility:** Tighter schemas may reject arguments accepted today. Review clients before making strict unknown-property rejection the default.

### 17. Improve stdio lifecycle and diagnostics

- Close stdin and wait for graceful process exit for a bounded interval.
- Terminate and then force-kill only after timeout.
- Retain stderr by byte limit, not chunk count.
- Redact retained stderr before reports.
- Test graceful shutdown, timeout, spawn errors, Windows command quoting, and child processes that ignore stdin closure.

### 18. Improve CLI and doctor validation

- Require safe integers for numeric flags and enforce each option’s actual lower bound.
- Make error text match the accepted range.
- Avoid shell-interpolated doctor commands; resolve and invoke known executables without constructing a shell command.
- Add Windows and non-Windows tests for command discovery and invocation.

---

## Phase 7 — Improve schema, token, and performance reporting

### 19. Define schema-linter limits

- Audit support against the JSON Schema version required by the verified MCP spec.
- Add coverage for output schemas, `$ref`, composition, conditional keywords, and bounded resource usage where feasible.
- Report unsupported schema constructs as not validated.
- If full validation is infeasible under the zero-dependency constraint, retain a clearly labeled linter and avoid claiming complete schema validation.

### 20. Correct token-estimation claims

- Remove the broad accuracy guarantee unless it is substantiated across tokenizer families.
- Label results as estimates and state that host/model framing can vary.
- Estimate canonical serialized tool definitions and list framing assumptions.
- Add optional user-provided calibration factors without adding runtime dependencies.
- Deduplicate servers in combined totals where identity can be established; clearly distinguish per-config totals from deduplicated totals.
- Cache repeated canonical serialization and hashing within one run.

### 21. Make performance limits visible

- Make page and item limits configurable.
- Mark results incomplete when a limit is reached.
- Add report-size limits or streaming where practical.
- Measure current sequential calls before introducing parallelism; test that concurrency does not worsen server compatibility or error handling.

---

## Phase 8 — Expand testing and release assurance

**Status (2026-12-29):** Windows release assurance completed for Node 20 and Node 26.12.0. All 90 tests pass on both runtimes. On Node 26.12.0, `npm run test:coverage` reports 84.80% lines, 73.83% branches, and 87.38% functions across the covered compiled project files. This is visibility only and has no threshold gate. Node 20 remains supported for tests; built-in coverage reporting requires Node 22 or newer. A Unix-like run remains outstanding because WSL is not installed in the validation environment.

The Phase 8 test groups are represented in the existing 17-suite regression harness. Browser-level report verification is not run in this environment; standalone HTML escaping and report-generation tests are included.

### Required test groups

1. **Protocol:** Current and legacy client/server flows, headers, metadata, responses, compatibility errors.
2. **Security:** Cross-origin SSE, redaction, untrusted config execution, redirects, private-network policy.
3. **Resource limits:** Oversized frames, bodies, SSE events, stderr, reports, and schema inputs.
4. **Baselines:** Complete-definition drift, duplicate names, legacy read/migration, deterministic hashing.
5. **Scanner:** Full metadata fields, evidence paths, hidden Unicode, secret corpus, false-positive cases.
6. **Config and fixer:** Invalid shapes, URL parsing, npx variants, atomic-write failures, Markdown escaping.
7. **Lifecycle:** Graceful stdio exit, spawn failures, platform-specific command execution.
8. **Reports:** JSON, SARIF, Markdown, terminal, and HTML redaction; browser-level HTML checks where practical.
9. **Coverage:** Publish module and branch coverage; gate security-critical modules after the first stable measurement.

### Release checklist

- Node 20 and current Node tests pass on Windows and at least one Unix-like platform.
- No runtime dependencies were introduced.
- Current-protocol claims match the conformance checklist.
- Migration notes document wire behavior, baseline versioning, live execution defaults, and fixer behavior.
- README and CHANGELOG describe active scan risks, compatibility, and audit limits.
- Security-sensitive changes include tests for the original failure mode and the corrected behavior.

---

## Suggested delivery sequence

| Release | Main contents | Compatibility impact |
|---|---|---|
| **0.11** | Cross-origin credential protection, redaction, bounded buffers, exact response IDs, config validation, regression tests | Mostly compatible; malformed server responses may now fail |
| **0.12** | Live-execution policy, destination/redirect controls, safer fixer, stdio lifecycle | CLI and fixer behavior changes; migration flags and notes required |
| **0.13** | Versioned complete baselines, broader metadata scanning, coverage reporting | Baseline migration and increased drift findings |
| **0.14** | Current MCP client support and bundled-server support, with tested legacy handling | Wire-protocol behavior changes |
| **0.15+** | Schema coverage, token estimates, performance work, optional trust-ledger direction | Mostly additive, though baseline/report schemas may evolve |

The exact version boundaries can change once implementation scope is known. The security fixes in the first two releases should be prioritized independently of the larger current-protocol work.

## Success criteria

The remediation is complete when:

- Current and supported legacy protocol behavior is backed by conformance tests.
- Live execution and network access have explicit, testable policies.
- No supplied credentials are forwarded to an untrusted origin.
- All untrusted transport input has bounded resource use and strict response validation.
- Baselines cover complete tool definitions and clearly identify legacy coverage.
- Reports show findings, evidence, redaction, and incomplete scan surfaces accurately.
- Config fixes are reviewable and writes are recoverable.
- The project still has zero runtime dependencies and supports Node 20+.
- Documentation distinguishes detection, verification, and runtime enforcement.
