# MiniShield v0.3.0

**MiniShield** is a small, header-only C++20 library for application-level request admission control and host-integrated agent intervention support.

- C++20; zero third-party dependencies.
- Per-client token-bucket rate limiting and request metadata limits.
- Bounded client tracking and atomic statistics.
- Optional hybrid event and per-client/per-second logging.
- Thread-safe logging diagnostics and same-process path-level writer coordination.
- Optional AIP templates, in-memory synthetic decoy resources, bounded JSONL audit, and findings handoff.

> **Scope boundary:** AIP prompts are cooperative messages; they cannot control an external AI by themselves. The default `ms::AIP::activate()` prepares a local decoy and returns `Prepared`. It does not redirect or isolate an external Agent. `Enforced` is reported only after a host-provided `AIPAccessController` confirms that the host has applied a decoy-only access policy. MiniShield does not provide a network gateway, proxy, socket handling, protocol parsing, distributed rate limiting, or upstream DDoS mitigation.

## Documentation

- [Complete API Reference](docs/API_REFERENCE.md)
- [AIP integration guide](docs/AIP.md)

## Quick start — request protection

```cpp
#include <minishield/minishield.hpp>

int main() {
    ms::Shield shield;
    shield.rate_limit(30.0, 10.0)
          .max_clients(2048)
          .max_payload(1024U * 1024U)
          .max_headers(64)
          .max_target(8192);
    shield.protect();

    ms::RequestMetadata request{
        .payload_size = 512, .header_count = 8, .target_length = 120
    };

    if (shield.admit("client-001", request)) {
        // Continue application processing.
    }
}
```

## Quick start — prepare the local AIP decoy

```cpp
#include <minishield/aip.hpp>

int main() {
    ms::AIP aip;
    const auto result = aip.activate();
    if (!result) return 1;

    // result.status == ms::AIPStatus::Prepared.
    // This is local preparation, not external-Agent isolation.
    const auto resource = aip.read_decoy_resource("/environment/system.json");
    aip.deactivate();
}
```

For enforced redirection, the host application must implement `ms::AIPAccessController` and pass it to `ms::AIP`. The adapter must atomically block the original target and permit only the isolated decoy across every access path available to the Agent. Its `block_session()` operation must fail closed. The controller must outlive the AIP object.

AIP resources are fixed synthetic examples using reserved `.invalid` domains. They are read-only and in-memory: no filesystem writer, database server, code executor, socket listener, or outbound network client is included. The host adapter records observed interactions and securely delivers JSONL reports.

## Hybrid logging

Logging remains opt-in and must be configured before `protect()`:

```cpp
ms::Shield shield;
shield.rate_limit(20.0, 5.0)
      .log_to("logs/minishield.log", 8U * 1024U * 1024U)
      .suspicion_threshold(10, 5);
shield.protect();
shield.flush_logs();
const auto log_status = shield.logging_status();
```

`logging_status()` returns `lines_written`, `write_failures`, and `rotation_failures`. Writes remain synchronous and flushed per line. Stop and join request threads before destroying a `Shield`.

## Build and test

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 1
ctest --test-dir build --output-on-failure
```

ThreadSanitizer:

```bash
cmake -S . -B build-tsan -G Ninja -DCMAKE_BUILD_TYPE=Debug -DMINISHIELD_ENABLE_TSAN=ON
cmake --build build-tsan --parallel 1
ctest --test-dir build-tsan --output-on-failure
```

## Integration notes

- Configure `Shield` and call `protect()` before starting worker threads.
- Keep a `Shield` alive until every worker using it has stopped and been joined.
- Supply stable, server-validated client identities; do not blindly trust forwarded-IP headers.
- Apply parser/streaming limits before buffering untrusted request bodies.
- Treat AIP prompt messages as cooperative instructions, never as access-control enforcement.
- Use upstream network controls for volumetric traffic and shared/distributed rate limiting.

## License

Apache-2.0. See [LICENSE](LICENSE).
