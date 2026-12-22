# Changelog

## [0.4.0] - Development

### Added
- Introduce an additive WAF foundation while retaining the v0.3.2 Shield, Rate Limiter, Logging, UI Bridge, and AIP APIs.
- Add a bounded, non-owning RequestView contract and host-adapter contracts for HTTP/1.1, HTTP/2, and HTTP/3.
- Add a module interface, configuration-time registry, deterministic policy combiner, and fail-closed built-in engine lifecycle.
- Add built-in request-structure and regular-header validation modules.
- Support custom module registration/replacement and complete custom engine replacement before initialization.
- Add optional metadata-only WAF audit events and a ShieldAuditSink adapter that reuses the existing Shield/EventLogger file logger.
- Add WAF contract tests and a dedicated integration guide.
- Add bounded IPv4/IPv6 trusted-proxy CIDR management with right-to-left X-Forwarded-For resolution and fail-closed handling of ambiguous or malformed proxy metadata.
- Harden HTTP framing validation against duplicate/mismatched Host, duplicate or invalid Content-Length, body-length mismatch, and Transfer-Encoding conflicts or unsupported codings.
- Add independent proxy/framing regression tests to the Release, TSan, and ASan/UBSan test configurations.

### Compatibility
- Keep the legacy Core Protection, Rate Limiter, Logging, UI Bridge, and AIP request-admission behavior/API compatible; add WAF audit recording through an opt-in extension.
- Defer Fluent DSL until the WAF module and policy interfaces stabilize.

### Scope and limitations
- Protocol adapters consume host-parsed requests; MiniShield does not implement HTTP wire parsing, TCP, TLS, QUIC, HPACK, or QPACK.
- SQLi, XSS, path traversal, multipart, file upload, and resumable streaming inspection are not yet implemented in this development foundation.
- This development entry is not a final v0.4.0 release declaration.


## [0.3.2] - Unreleased

### Security
- Make Shield initialization transactional and fail closed on invalid rate/request-guard configuration.
- Require explicit opt-in before runtime protection can be disabled.
- Require scoped AIP enforcement receipts and confirmed session blocking; distinguish attested surfaces from universal isolation.
- Bound client tracking, timeline windows, request sizes and keys; use O(1) LRU timeline eviction, avoid per-key timeline allocation at client-capacity rejection, and scan completed timeline buckets at most once per second.
- Escape log control bytes and reject direct active-log symlinks.
- Synchronize UI binding snapshots and serialize callback invocation; distinguish callback failure after a committed toggle.

### Added
- AIP policy generation and declared access-surface reporting.
- Monotonic per-session audit sequence and process-unique default session correlation IDs.
- Security regression tests for fail-closed configuration, AIP receipts, UI authorization, callback concurrency, client churn and log encoding.
- Unix loopback HTTP benchmark transferring 1,000,000 HTTP/1.1 requests over four persistent TCP connections, with response/statistics cross-checks.

## [0.3.1] - Unreleased

### Added
- Framework-neutral UI Bridge for connecting host-owned GUI widgets to MiniShield actions.
- Button bindings for built-in protection/logging actions and user-defined C++ callbacks.
- Toggle binding for two-way read/write access to protection state.
- Management snapshots for request statistics and logging diagnostics.
- Runtime protection enable/disable state, exposed through the trusted in-process management API.
- UI Bridge integration guide and dedicated tests.

### Fixed
- Probe ThreadSanitizer runtime execution before instrumenting test binaries; gracefully fall back to ordinary tests when the host runtime cannot run.
- Explicitly consume the timeline writer return value while retaining write-failure diagnostics through LoggingStatus.

### Compatibility
- Existing request admission, logging, and AIP APIs remain available.
- UI Bridge is opt-in through <minishield/ui.hpp>; no GUI framework or third-party dependency is introduced.
- C++20 and header-only distribution are retained.

### Limitations
- The bridge is a native in-process API, not an HTTP/REST, IPC, or remote-control server.
- The host application owns widgets, event-loop integration, refresh timing, authentication, and authorization.
- Disabling protection bypasses both metadata validation and rate limiting; use only from a trusted administrative interface.

## [0.3.0] - 2026-12-20

### Added
- AIP intervention JSON templates and JSON Schemas for stop/handoff and decoy redirection.
- A bounded, read-only in-memory decoy dataset containing synthetic records only.
- Host-provided AIPAccessController integration with explicit Prepared versus Enforced states and fail-closed session blocking.
- Bounded JSONL interaction audit and deduplicated security-finding export.
- Standalone <minishield/aip.hpp> API and dedicated AIP tests.

### Compatibility
- Existing ms::Shield APIs and v0.2.1 behavior remain unchanged.
- C++20 and zero third-party dependencies are retained.

### Limitations
- Prompt templates are cooperative messages, not enforcement.
- The library does not implement network routing, sockets, a proxy, external-Agent integration, or a database server.
