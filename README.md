# MiniShield

**MiniShield** is a small, header-only C++20 library that helps applications apply basic request-admission controls with very little integration code.

- Zero third-party dependencies.
- Header-only; no separate library build is required.
- Small, separated modules with one umbrella include.
- Portable C++20 implementation using the C++ Standard Library.

> MiniShield is an application-layer building block, not a complete DDoS mitigation system. It cannot stop traffic that saturates an upstream network link. Use appropriate infrastructure-level protections as well.

## Features (v0.2.0)

- Per-client token-bucket rate limiting.
- Request metadata limits for payload size, header count, and target length.
- Bounded client tracking with idle-entry cleanup.
- Basic atomic statistics.
- Hybrid logging: per-request event records and per-IP/per-second summaries.
- Bounded log-file rotation and configurable repeated-rejection suspicion signals.
- Thread-safe rate-limiter access.

## Repository layout

```text
include/minishield/
├── core/
│   ├── config.hpp
│   └── types.hpp
├── protection/
│   ├── token_bucket.hpp
│   ├── rate_limiter.hpp
│   └── request_guard.hpp
├── tracking/
│   ├── statistics.hpp
│   └── ip_timeline.hpp
├── logging/
│   ├── log_writer.hpp
│   └── event_logger.hpp
├── shield.hpp
└── minishield.hpp
tests/
└── test_main.cpp
```

Each header can be included independently where appropriate. Most users only need the umbrella header:

```cpp
#include <minishield/minishield.hpp>
```

## Quick start

Configure MiniShield once during application startup, before processing requests:

```cpp
#include <minishield/minishield.hpp>

int main() {
    ms::Shield shield;

    shield.rate_limit(30.0, 10.0)  // burst capacity, tokens per second
          .max_clients(2048)
          .max_payload(1024U * 1024U)
          .max_headers(64)
          .max_target(8192);

    shield.protect();

    // In your server's request loop:
    // if (!shield.admit(request.client_key, request.metadata))
    //     continue; // reject before expensive application work
    // handle_request(request);

    return 0;
}
```

The example's request loop is an integration sketch: MiniShield does not open sockets, parse HTTP, or provide a server. Your network/server layer must supply a stable client key and the request metadata.

### What the rate-limit arguments mean

`rate_limit(capacity, refill_per_second)` configures a token bucket. A capacity of `30` permits a burst of up to 30 request-cost units; the bucket then replenishes at 10 units per second. Each call to `admit()` costs one unit in v0.1.0.

### Request metadata

`RequestMetadata` contains the values your server has already parsed:

- `payload_size`: request body or payload size in bytes.
- `header_count`: number of parsed headers.
- `target_length`: request-target length in bytes.

MiniShield checks these values; it is not a protocol parser. Enforce parser-level limits while reading data too, so oversized input is rejected before it is fully buffered.


## Hybrid IP logging (v0.2.0)

Logging is opt-in. Configure it before `protect()`:

```cpp
#include <minishield/minishield.hpp>

int main() {
    ms::Shield shield;

    shield.rate_limit(20.0, 5.0)
          .max_clients(1024)
          .log_to("logs/minishield.log", 8U * 1024U * 1024U)
          .suspicion_threshold(10, 5);

    shield.protect();

    // For each parsed request:
    // shield.admit(validated_client_ip, request_metadata);

    // Optional: persist the current per-second summaries now.
    shield.flush_logs();
}
```

The hybrid logger writes two record types to a tab-separated log:

- `EVENT`: one record per admitted, rate-limited, or invalid request, timestamped in UTC to the second.
- `IP_SECOND`: a summary for each tracked client and completed second, with request, accepted, rejected, and invalid counts.

A `SUSPICIOUS_ACTIVITY` event is emitted once when a client reaches the configured number of rate-limited requests inside the rolling time window. This is a heuristic signal, not proof of an attack and not an automatic block.

The log writer rotates the current file to `.1` when the configured size limit would be exceeded. The parent directory must already exist. Logging is synchronous and performs file I/O on the request path; it is intentionally simple and dependency-free, so applications with strict latency requirements should provide an asynchronous logging layer outside MiniShield. Call `flush_logs()` during orderly shutdown to write the final partial-second summaries.

Client keys are capped and sanitized in log output. Supply a stable, server-validated client identity; do not trust arbitrary forwarded-IP headers. Logs may contain client IP addresses, so protect their filesystem permissions and retention.

## Build and test

A C++20 compiler and CMake 3.20+ are required for the test suite.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
```

The library itself is header-only. CMake's Threads package is used only by the concurrency test; MiniShield does not require a third-party runtime library.

## Important integration notes

- Use a stable, server-validated client identity as `client_key`. Do not blindly trust client-supplied forwarding headers as an IP identity.
- The limiter is local to one `Shield` instance in one process. It is not shared across multiple workers or machines.
- Configure the object before starting request-processing threads. Treat configuration as immutable after `protect()`.
- Call `admit()` before expensive application work. It cannot protect work already performed by the server's parser or network stack.
- Add connection limits, read/write timeouts, upstream filtering, and infrastructure-level DDoS protection in the surrounding server deployment.

## License

MIT. See [LICENSE](LICENSE).
