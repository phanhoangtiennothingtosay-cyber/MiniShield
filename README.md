# MiniShield

**MiniShield** is a small, header-only C++20 library for basic application-level request admission control.

- C++20 and zero third-party dependencies.
- Header-only; no separate library build is required.
- Modular implementation with one convenient umbrella header.
- Per-client token-bucket rate limiting.
- Request metadata limits for payload size, header count, and request-target length.
- Bounded client tracking and atomic statistics.
- Optional hybrid event and per-IP/per-second logging.

> **Scope:** MiniShield is an application-layer building block, not a complete DDoS mitigation system. It does not provide sockets, protocol parsing, connection management, or distributed rate limiting, and it cannot stop traffic that saturates an upstream network link. Deploy it alongside parser-level limits, timeouts, connection controls, reverse-proxy filtering, and upstream network protection.

## Documentation

**[Complete API Reference — v0.2.0](docs/API_REFERENCE.md)**

The API reference documents every public `Shield` method, configuration defaults, request metadata, statistics, log format, lower-level components, examples, thread-safety, and known limitations.

## Quick start

```cpp
#include <minishield/minishield.hpp>

int main() {
    ms::Shield shield;

    shield.rate_limit(30.0, 10.0) // burst capacity, refill tokens/second
          .max_clients(2048)
          .max_payload(1024U * 1024U)
          .max_headers(64)
          .max_target(8192);

    shield.protect();

    ms::RequestMetadata request{
        .payload_size = 512,
        .header_count = 8,
        .target_length = 120
    };

    if (shield.admit("client-001", request)) {
        // Continue application processing.
    } else {
        // Reject before expensive application work.
    }
}
```

## Hybrid logging (v0.2.0)

Logging is opt-in and must be configured before `protect()`:

```cpp
ms::Shield shield;

shield.rate_limit(20.0, 5.0)
      .log_to("logs/minishield.log", 8U * 1024U * 1024U)
      .suspicion_threshold(10, 5);

shield.protect();

// Call admit() for each parsed request.

shield.flush_logs(); // during orderly shutdown
```

The logger records one event per request and aggregates per-client/per-second counts. A `SUSPICIOUS_ACTIVITY` marker is emitted the first time a tracked client reaches the configured number of rate-limited rejections in the rolling time window. This is a heuristic signal, not proof of an attack and not an automatic block.

The log writer rotates the active file to `.1` when the size limit would be exceeded. Its parent directory must already exist. Writes are synchronous and flushed per line, so disk I/O can add request-path latency. In v0.2.0, logging failures are not exposed through a public status counter.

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
docs/
└── API_REFERENCE.md
tests/
└── test_main.cpp
```

## Build and test

Requirements: C++20 compiler and CMake 3.20 or newer. Ninja is optional.

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 1
ctest --test-dir build --output-on-failure
```

The CMake target is `MiniShield::MiniShield`. The library itself is header-only; CMake's Threads dependency is used by the test executable.

## Integration notes

- Supply a stable, server-validated client key. Do not blindly trust client-provided forwarded-IP headers.
- Populate `RequestMetadata` from values your server has actually parsed.
- Enforce parser and streaming limits before buffering an entire oversized request.
- Configure the `Shield` before starting request-processing threads and keep it alive until those threads stop.
- The limiter is local to one `Shield` instance in one process; it is not shared across workers or machines.
- Protect log files because they may contain client IP addresses.

## License

MIT. See [LICENSE](LICENSE).
