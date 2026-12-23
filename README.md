# MiniShield v0.4.0 (development)

**MiniShield** is a small, header-only C++20 library for application-level request admission control and host-integrated agent intervention support.

- C++20 and zero third-party dependencies.
- Per-client token-bucket rate limiting and request metadata limits.
- Bounded client tracking and atomic statistics.
- Optional hybrid event and per-client/per-second logging.
- Thread-safe logging status counters and same-process path-level writer coordination.
- Optional AIP templates, in-memory synthetic decoy resources, bounded JSONL audit, and findings handoff.
- Framework-neutral UI Bridge for connecting user-built GUI widgets to MiniShield actions, callbacks, and state.
- Initial Built-in WAF foundation with HTTP/1.1, HTTP/2, and HTTP/3 host-adapter contracts, module registry, policy engine, custom engine replacement, and optional Shield audit integration.

> **Scope:** MiniShield is an application-layer building block, not a complete DDoS mitigation system. AIP prompt templates are cooperative instructions and cannot control an external AI by themselves. The default AIP activation prepares a local decoy only; host enforcement is reported only for access surfaces explicitly attested by the host adapter. This receipt does not prove that routes outside the host-controlled boundary are blocked. MiniShield does not provide sockets, protocol parsing, connection management, distributed rate limiting, upstream network mitigation, or a GUI framework.

## Documentation

- [Complete API Reference](docs/API_REFERENCE.md)
- [UI Bridge Integration Guide](docs/UI_BRIDGE.md)
- [AIP Integration Guide](docs/AIP.md)
- [WAF Integration Guide](docs/WAF.md)

## Quick start

~~~cpp
#include <minishield/minishield.hpp>

int main() {
    ms::Shield shield;
    shield.rate_limit(30.0, 10.0).max_clients(2048)
          .max_payload(1024U * 1024U).max_headers(64).max_target(8192);
    shield.protect();

    ms::RequestMetadata request{
        .payload_size = 512, .header_count = 8, .target_length = 120
    };

    if (shield.admit("client-001", request)) {
        // Continue application processing.
    }
}
~~~

## WAF — Built-in foundation (v0.4.0 development)

The WAF is additive; existing v0.3.2 Shield, Rate Limiter, Logging, UI Bridge,
and AIP interfaces remain available. The initial foundation provides a bounded
RequestView, HTTP/1.1/2/3 host-adapter contracts, a module registry, deterministic
policy evaluation, structural request/header validation, and custom engine
replacement.

The adapters consume requests already parsed by the host HTTP stack. They do
not implement HTTP wire parsing, TCP, TLS, QUIC, HPACK, or QPACK. SQLi, XSS,
path-traversal, multipart, file-upload, and resumable streaming inspection are
not implemented in this development foundation and are not advertised as active
protection. See [docs/WAF.md](docs/WAF.md) for the exact boundary and limitations.

~~~cpp
#include <minishield/waf.hpp>

minishield::waf::WafFirewall firewall;
if (!firewall.initialize()) return 1;
// Inspect only host-parsed requests and enforce every non-Allow decision.
~~~

Fluent DSL is deferred until the module, policy, and lifecycle APIs stabilize.

### WAF audit integration

WAF audit is opt-in and reuses the existing Shield logger:

~~~cpp
#include <minishield/waf.hpp>

ms::Shield shield;
shield.log_to("logs/minishield.log");
if (!shield.protect()) return 1;

ms::waf::WafFirewall firewall;
firewall.set_audit_sink(std::make_shared<ms::waf::ShieldAuditSink>(shield));
if (!firewall.initialize()) return 1;
~~~

The Shield must outlive the audit sink and all request workers. Audit records
contain decision metadata only; raw bodies and header values are never written.
Audit write failures are counted separately and do not change WAF decisions.

## UI Bridge — connect your own GUI

The UI Bridge does not create a GUI. Use Qt, Dear ImGui, GTK, or another toolkit to build the interface, then connect its native events to MiniShield bindings:

~~~cpp
#include <minishield/minishield.hpp>
#include <minishield/ui.hpp>

ms::Shield shield;
shield.protect();

ms::UIBridge ui(shield);

auto protect_button = ui.button("protect")
    .on_click(ms::action::enable_protection);

auto custom_button = ui.button("custom")
    .on_click([] {
        // Your own application logic.
    });

auto protection_toggle = ui.toggle("protection")
    .bind(ms::property::protection_enabled);

// Connect GUI signals to:
// protect_button.click();
// custom_button.click();
// protection_toggle.set(gui_checked);
//
// Refresh widget state from:
// protection_toggle.value();
~~~

The bridge also exposes ui.statistics() and ui.logging_status() for dashboard panels. It is a native, in-process C++ API—not an HTTP server or remote-control endpoint. Runtime disable is denied by default; opt in before protect() with shield.allow_runtime_disable() only when a trusted administrative path is in place. See the UI Bridge Integration Guide.

Keep each binding alive while its GUI widget can invoke it. Stop or disconnect GUI callbacks before destroying the associated `Shield`.

## AIP — local decoy preparation

~~~cpp
#include <minishield/aip.hpp>

int main() {
    ms::AIP aip;
    const auto result = aip.activate();
    if (!result) return 1;

    // Prepared means local synthetic data is ready.
    // It does not mean an external Agent has been redirected.
    const auto resource = aip.read_decoy_resource("/environment/system.json");
    aip.deactivate();
}
~~~

For host enforcement, implement ms::AIPAccessController and return an AIPEnforcementReceipt with a nonzero policy generation and the exact access surfaces covered. The controller must block the original target, permit only the isolated decoy on those declared surfaces, and confirm session blocking during teardown. A valid receipt is a host attestation, not independent proof of routes the host did not register or control. Prefer the shared_ptr AIP constructor for controller lifetime safety. See docs/AIP.md.

## Hybrid logging

Logging is opt-in and must be configured before protect():

~~~cpp
ms::Shield shield;
shield.rate_limit(20.0, 5.0)
      .log_to("logs/minishield.log", 8U * 1024U * 1024U)
      .suspicion_threshold(10, 5);
shield.protect();
shield.flush_logs();
const auto log_status = shield.logging_status();
~~~

logging_status() returns lines_written, write_failures, and rotation_failures. Failed file opens, writes, and rotations are observable; a failed rotation does not append to an oversized active file.

All LogWriter instances in one process that resolve to the same normalized absolute path share a path state and mutex. This protects size checks, writes, and rotation between separate Shield instances. Direct symlinks at the active log path are rejected. The parent directory must still be private and not attacker-writable: standard C++ stream APIs cannot eliminate parent-path replacement races or provide cross-process locking. Distinct symlink/hard-link aliases and separate processes are not coordinated.

Writes remain synchronous and flushed per line. This is a reliability patch, not an asynchronous logger: disk I/O and the per-logger mutex can still add request-path latency. Stop and join all request threads before destroying the Shield. flush_logs() is serialized with event recording.

A flush emits the current partial-second timeline snapshot. More requests in the same second after that flush may produce another partial snapshot with the same second timestamp; consumers should aggregate those rows for a full-second total.

## Build and test

~~~bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 1
ctest --test-dir build --output-on-failure
~~~

The Unix-only `MiniShieldLocalhostLoad1MTests` target sends exactly 1,000,000 HTTP/1.1 requests over persistent TCP connections to `127.0.0.1`. It uses four concurrent connections and batches of 128 requests. The test parses each request server-side, calls `Shield::admit()`, and checks that client-observed HTTP 204/429 responses exactly match MiniShield statistics. The fixed test policy accepts 10,000 requests and rate-limits 990,000. This is a local functional/throughput benchmark only, not an Internet-facing server test, distributed-load test, or evidence of DDoS mitigation. It is labelled `load` and runs in the normal Release CTest suite; sanitizer CI jobs exclude this throughput benchmark.

AddressSanitizer + UndefinedBehaviorSanitizer build (GCC or Clang):

~~~bash
cmake -S . -B build-asan-ubsan -G Ninja -DCMAKE_BUILD_TYPE=Debug \
  -DMINISHIELD_ENABLE_ASAN=ON -DMINISHIELD_ENABLE_UBSAN=ON
cmake --build build-asan-ubsan --parallel 1
ctest --test-dir build-asan-ubsan --output-on-failure
~~~

ASan and UBSan can be enabled independently or together. CMake applies their
compile and link instrumentation to the five core test executables. The synthetic
load/throughput executables remain uninstrumented and still run in the CTest
suite. A successful build alone is not a sanitizer pass: the instrumented tests
must execute successfully. Unsupported sanitizer runtimes are not silently
treated as instrumented test runs. TSan cannot be combined with ASan or UBSan
in one build directory.

To verify that the compiler commands contain the instrumentation flags:

~~~bash
ninja -C build-asan-ubsan -t commands | grep -- '-fsanitize='
~~~

ThreadSanitizer build (GCC or Clang):

~~~bash
cmake -S . -B build-tsan -G Ninja -DCMAKE_BUILD_TYPE=Debug -DMINISHIELD_ENABLE_TSAN=ON
cmake --build build-tsan --parallel 1
ctest --test-dir build-tsan --output-on-failure
~~~

CMake first runs a small multi-threaded TSan runtime probe. If the sanitizer runtime crashes or cannot execute on the current host, CMake prints a warning and builds the tests without TSan instrumentation instead of letting the sanitizer runtime crash the suite. In that fallback case, passing CTest results validate normal behavior only; they do **not** constitute a ThreadSanitizer race check. The Ubuntu CI job still runs the fully instrumented suite. To retry the probe after changing the toolchain/runtime, remove `MINISHIELD_TSAN_RUNTIME_WORKS` from the CMake cache or use a fresh build directory.

Tests cover concurrent request logging and UI callback dispatch, bounded client churn and timeline eviction, request/configuration hard limits, escaped log keys, direct symlink rejection, AIP enforcement receipts and block confirmation, and callback failure after committed state changes.

## v0.3.2 Security hardening

- Shield initialization is transactional; invalid configurations fail closed.
- Runtime disable is denied by default. Explicitly opt in before `protect()` with `allow_runtime_disable()` only for a trusted administrative path.
- Client and timeline resources have hard bounds. Client-capacity pressure is represented separately from ordinary token-bucket exhaustion.
- AIP enforcement requires a scoped receipt and a host-side confirmation that the exact policy generation remains active. It covers only declared surfaces, not unknown paths or external routes.
- AIP shutdown reports whether the host confirmed blocking. The shared-controller constructor is available for safe lifetime ownership.
- UI bindings use handler snapshots and serialized callback invocation. A toggle callback failure after commit is reported distinctly.

## Integration notes

- Configure the Shield and call protect() before starting worker threads.
- Keep the Shield alive until every worker and UI binding using it has stopped.
- Supply a stable, server-validated client key; do not blindly trust forwarded-IP headers.
- Populate metadata from parsed values and enforce parser/streaming limits before buffering untrusted bodies.
- Protect log files because they may contain client identifiers.
- Use upstream network controls for volumetric traffic and shared/distributed rate limiting.
- Restrict administrative GUI actions to trusted users. The UI Bridge does not provide authentication or authorization.

### Trusted proxy management and HTTP framing checks

The WAF includes an opt-in, configuration-time Proxy Trust Manager for bounded
IPv4/IPv6 CIDR allowlists and X-Forwarded-For resolution. Forwarded values are
ignored unless the immediate transport peer belongs to an explicitly trusted
network; trusted chains are walked right-to-left and malformed, duplicate,
overlong, or over-hop-limit metadata fails closed. HTTP header validation also
checks duplicate or mismatched Host fields, duplicate/invalid Content-Length,
body-length mismatches, and conflicting or unsupported Transfer-Encoding.

This is not a TCP listener, reverse-proxy server, TLS terminator, or CONNECT
tunnel implementation. The host supplies the transport peer and must apply the
resolved address deliberately when creating a rate-limit identity.

## License

Apache-2.0. See LICENSE.
