# Changelog

## [0.3.0] - Unreleased

### Added
- AIP intervention JSON templates and JSON Schemas for stop/handoff and decoy redirection.
- A bounded, read-only in-memory decoy dataset containing synthetic records only.
- Host-provided `AIPAccessController` integration with explicit `Prepared` versus `Enforced` states and fail-closed session blocking.
- Bounded JSONL interaction audit and deduplicated security-finding export.
- Standalone `<minishield/aip.hpp>` API and dedicated AIP tests.

### Compatibility
- Existing `ms::Shield` APIs and v0.2.1 behavior remain unchanged.
- C++20 and zero third-party dependencies are retained.

### Limitations
- Prompt templates are cooperative messages, not enforcement.
- The library does not implement network routing, sockets, a proxy, external-Agent integration, or a database server.
