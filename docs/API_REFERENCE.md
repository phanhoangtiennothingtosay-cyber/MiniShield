# MiniShield API Reference

**Version:** v0.3.2  
**Language:** C++20  
**Distribution:** Header-only, zero third-party dependencies

This document describes the public API exposed by `<minishield/minishield.hpp>`, including configuration, request checks, rate limiting, statistics, and hybrid logging.

> MiniShield provides application-level request admission controls. It is not a network server, protocol parser, WAF, or complete DDoS mitigation service. It cannot prevent an upstream link from being saturated.

## 1. Include and namespace

The recommended include is:

```cpp
#include <minishield/minishield.hpp>
```

The canonical namespace is `minishield`. The shorter alias `ms` is also provided:

```cpp
minishield::Shield shield;
// Equivalent:
ms::Shield shield;
```

## 2. Typical lifecycle

Configure a `Shield` before starting request-processing threads. Call `protect()` once, then call `admit()` or `allow()` for each request.

```cpp
#include <minishield/minishield.hpp>

int main() {
    ms::Shield shield;

    shield.rate_limit(30.0, 10.0)
          .max_clients(2048)
          .max_payload(1024U * 1024U)
          .max_headers(64)
          .max_target(8192)
          .log_to("logs/minishield.log")
          .suspicion_threshold(10, 5);

    shield.protect();

    ms::RequestMetadata request{
        .payload_size = 512,
        .header_count = 8,
        .target_length = 120
    };

    const bool accepted = shield.admit("client-001", request);
    if (accepted) {
        // Continue application processing.
    } else {
        // Reject the request before expensive application work.
    }

    shield.flush_logs();
}
```

All configuration methods return `Shield&`, so they can be chained. Configuration methods called after `protect()` throw `std::logic_error`.

## 3. Shield configuration API

### `rate_limit(double capacity, double refill_per_second)`

Configures a per-client token bucket.

- `capacity`: maximum number of tokens held by one client's bucket; also the maximum burst allowance.
- `refill_per_second`: number of tokens replenished per second.
- Each call to `Shield::allow()` or `Shield::admit()` consumes exactly one token.
- A request is rate-limited when its client's bucket does not have one token available. Hard limits are 16,384 clients, 1,024 bytes per key, and 1,000,000 for capacity/refill values.

Example:

```cpp
shield.rate_limit(30.0, 10.0);
```

This permits a burst of up to 30 requests for a new client, then replenishes at 10 requests per second. It is a token-bucket policy, not a strict fixed-window counter.

Both values must be finite, greater than zero, and no greater than 1,000,000. Invalid rate-limit configuration makes `protect()` fail closed; direct `RateLimiter` and `TokenBucket` construction throws `std::invalid_argument`.

### `max_clients(std::size_t count)`

Sets the maximum number of client keys tracked simultaneously.

- Default: `4096`.
- A value of zero or greater than 16,384 is invalid and causes `protect()` to fail.
- When the table is full, expired clients are scanned at most once per second; if it is still full, a new client is rejected with `RateLimitResult::ClientCapacityReached`.
- Existing tracked clients can continue to be evaluated.

Example:

```cpp
shield.max_clients(2048);
```

### `max_payload(std::size_t bytes)`

Sets the maximum accepted `RequestMetadata::payload_size`, measured in bytes.

- Default: `1 MiB` (`1U * 1024U * 1024U`).
- A payload larger than the limit is invalid.
- A value of zero permits only a payload size of zero.

```cpp
shield.max_payload(512U * 1024U); // 512 KiB
```

### `max_headers(std::size_t count)`

Sets the maximum accepted number of parsed headers.

- Default: `64`.
- A count greater than the limit is invalid.
- A value of zero permits only zero headers.

```cpp
shield.max_headers(48);
```

### `max_target(std::size_t bytes)`

Sets the maximum accepted request-target length, measured in bytes.

- Default: `8192`.
- A length greater than the limit is invalid.
- A value of zero permits only an empty target.

```cpp
shield.max_target(4096);
```

### `allow_runtime_disable(bool allow = true)`

Must be configured before `protect()`. Runtime disable is denied by default. Call this only when a trusted host administrative path authenticates and authorizes every caller who can reach the disable control.

### `protect()`

Finalizes the configuration and constructs the internal rate limiter and optional logger.

```cpp
if (!shield.protect()) {
    // Initialization did not report success.
}
```

`protect()` returns false if configuration is invalid, exceeds hard limits, or any component cannot be initialized. Initialization is transactional: limiter, request guard and optional logger become visible only after all have been constructed. Calling it again after successful initialization returns true. Call it during startup, before concurrent request processing.

### `log_to(std::string path, std::size_t max_file_bytes = 8U * 1024U * 1024U)`

Enables hybrid logging.

- `path`: destination log file.
- `max_file_bytes`: maximum size of the active log file before rotation; default is 8 MiB.
- The parent directory must already exist and must not be writable by untrusted users.
- A direct symlink at the active log-file path is rejected. This check cannot eliminate parent-directory replacement races or cross-process/path-alias races.
- Logging is opt-in; without this call no event log is created.
- A size limit of zero makes the writer refuse writes.
- A single log line larger than the configured limit is refused.

```cpp
shield.log_to("logs/minishield.log", 8U * 1024U * 1024U);
```

When the next line would exceed the limit, the active file is rotated to `<path>.1`; the previous `.1` is removed. This is a single-backup rotation policy, not multi-generation archival.

**Performance and concurrency:** writes remain synchronous and flushed per line on the request path, so disk I/O can add latency. Each EventLogger serializes its timeline and file writes. Completing prior-second buckets scans the bounded timeline only when the event timestamp advances to a new second, not on every request. All LogWriter instances in the same process that resolve to the same normalized absolute path share a path state and mutex around size checks, append, and rotation. If writers configure different positive maximum sizes, the smallest limit remains effective for that path-state lifetime. A zero-limit writer refuses its own writes but does not disable other writers. Separate processes and distinct symlink/hard-link aliases are not coordinated.

**Error reporting:** failed opens, writes, and rotations are counted. A failed rotation prevents appending to an oversized active file. The admission result is not changed by logging failure; applications should inspect `logging_status()` when they need operational visibility.

### `logging_status() const noexcept`

Returns a thread-safe snapshot of the logger counters:

| Field | Meaning |
|---|---|
| `lines_written` | Log lines successfully written and flushed |
| `write_failures` | File open, size inspection, append, flush, invalid destination, or rotation failures |
| `rotation_failures` | Failures while removing the previous backup or renaming the active file |

When logging is disabled or the Shield has not been initialized, the returned snapshot contains zeroes. Counters are cumulative for the logger lifetime.

```cpp
const auto status = shield.logging_status();
std::cout << "Log write failures: " << status.write_failures << '\n';
std::cout << "Rotation failures: " << status.rotation_failures << '\n';
```
### `suspicion_threshold(std::uint64_t rejected_count, std::uint64_t window_seconds)`

Configures the repeated-rate-limit heuristic used by the hybrid logger.

- Default: `10` rate-limited requests within `5` seconds.
- The counter applies to rate-limited rejections, not invalid request metadata.
- A zero window is normalized to one second.
- A threshold of zero disables suspicion markers.
- The suspicion window is limited to 60 seconds. When a tracked client first reaches the threshold, the logger emits `SUSPICIOUS_ACTIVITY`.

```cpp
shield.suspicion_threshold(20, 10); // 20 rate-limited requests in 10 seconds
```

The marker is emitted only on the first threshold crossing for that tracked client entry. In v0.2.0, the marker state is not reset when the rolling rejection count later falls below the threshold. The signal is a heuristic, not proof of malicious activity, and does not automatically block a client.

## 4. Request data types

### `RequestMetadata`

The server supplies metadata after parsing a request:

```cpp
struct RequestMetadata {
    std::size_t payload_size = 0;
    std::size_t header_count = 0;
    std::size_t target_length = 0;
};
```

| Field | Meaning |
|---|---|
| `payload_size` | Body/payload size in bytes |
| `header_count` | Number of parsed headers |
| `target_length` | Request-target length in bytes |

MiniShield does not parse HTTP or any other protocol. Your server must populate these fields accurately. Enforce parser and streaming limits while reading input as well; a post-parse metadata check cannot undo memory already consumed by an oversized request.

### `GuardResult`

`RequestGuard::inspect()` returns one of:

- `GuardResult::Accepted`
- `GuardResult::PayloadTooLarge`
- `GuardResult::TooManyHeaders`
- `GuardResult::TargetTooLarge`

The first failing condition is returned in this order: payload size, header count, then target length.

## 5. Request admission methods

### `bool admit(std::string_view client_key, const RequestMetadata& request)`

Performs metadata validation first, then rate limiting.

```cpp
ms::RequestMetadata metadata{
    .payload_size = 512,
    .header_count = 8,
    .target_length = 120
};

if (shield.admit("192.0.2.10", metadata)) {
    handle_request();
} else {
    reject_request();
}
```

Behavior:

1. If `protect()` has not been called, returns `false`.
2. If metadata exceeds a configured limit, increments the invalid statistic, emits `INVALID_REQUEST` when logging is enabled, and returns `false`.
3. Otherwise consumes one token for the client.
4. Returns `true` when admitted; otherwise returns `false` for a rate-limited or capacity-rejected client.

### `bool allow(std::string_view client_key)`

A simpler admission check when the caller does not need metadata limits.

```cpp
if (shield.allow("client-001")) {
    handle_request();
}
```

It uses the same per-client token bucket and consumes one token per call. It does not inspect payload size, header count, or target length.

An empty client key, a key longer than the internal maximum (128 bytes by default), or an invalid rate-limit input is rejected, counted as invalid, and logged as `INVALID_REQUEST`. Ordinary bucket rejection is logged as `RATE_LIMITED`; client-capacity pressure is logged as a global `CLIENT_CAPACITY_REACHED` event without creating a per-key timeline entry.

### `GuardResult inspect(const RequestMetadata& request) const noexcept`

Checks only the metadata limits and does not consume a rate-limit token.

```cpp
const auto result = shield.inspect(metadata);
if (result != ms::GuardResult::Accepted) {
    reject_request();
}
```

This method does not increment the Shield statistics or write a log event. Use `admit()` when you want the combined metadata and rate-limit decision with statistics/logging.

## 6. Statistics and tracking

### `StatisticsSnapshot statistics() const noexcept`

Returns a snapshot with these counters:

| Field | Meaning |
|---|---|
| `accepted` | Requests admitted by the rate limiter |
| `rejected` | Requests rejected by rate limiting or client-capacity pressure |
| `invalid` | Invalid metadata or invalid rate-limiter inputs |
| `evicted` | Client entries removed after their idle timeout |

```cpp
const auto stats = shield.statistics();

std::cout << "Accepted: " << stats.accepted << '\\n';
std::cout << "Rejected: " << stats.rejected << '\\n';
std::cout << "Invalid:  " << stats.invalid << '\\n';
std::cout << "Evicted:  " << stats.evicted << '\\n';
```

Counters use atomic operations. The snapshot is not a transactional view across all four counters while requests are concurrently arriving.

### `std::size_t tracked_clients() const`

Returns the current number of client entries in the rate limiter.

```cpp
std::cout << "Tracked clients: " << shield.tracked_clients() << '\\n';
```

Expired clients are cleaned when a new client needs a slot and the table is full. This is not a background timer.

### `void flush_logs()`

Writes the current partial-second per-client summaries immediately.

```cpp
shield.flush_logs();
```

Call this during orderly shutdown if logging is enabled. The `Shield` destructor also flushes the logger. Do not destroy a `Shield` while other threads are still calling its methods.

## 7. Hybrid log format

Each record is tab-separated and timestamped in UTC with one-second precision.

### Event records

```text
2026-12-18T05:48:48Z    EVENT    192.0.2.10    REQUEST_ACCEPTED
2026-12-18T05:48:48Z    EVENT    192.0.2.10    RATE_LIMITED
2026-12-18T05:48:48Z    EVENT    192.0.2.10    INVALID_REQUEST
2026-12-18T05:48:48Z    EVENT    192.0.2.10    SUSPICIOUS_ACTIVITY
```

Possible event names include `REQUEST_ACCEPTED`, `RATE_LIMITED`, `CLIENT_CAPACITY_REACHED`, `INVALID_REQUEST`, and `SUSPICIOUS_ACTIVITY`.

### Per-IP/per-second summaries

```text
2026-12-18T05:48:48Z    IP_SECOND    192.0.2.10    requests=6 accepted=2 rejected=4 invalid=0
```

A summary is written when a later event advances the timeline to another second, or when `flush_logs()` / the destructor flushes the current partial second. If no later request arrives, the last partial-second summary remains pending until flush or destruction. A flush clears the current partial bucket; later events in that same second can therefore create another partial summary with the same timestamp. Consumers wanting one full-second total should aggregate rows by client key and timestamp.

Client keys are bounded and rendered with control/non-ASCII bytes escaped as printable hex for log output. Use a stable, server-validated client identity. Do not blindly trust arbitrary client-provided forwarding headers. Log files may contain IP addresses; protect their permissions and retention.

## 8. Defaults

| Setting | Default |
|---|---:|
| Token-bucket capacity | 20 tokens |
| Refill rate | 5 tokens/second |
| Maximum tracked clients | 4096 |
| Maximum client-key length | 128 bytes |
| Client idle timeout | 120 seconds |
| Maximum payload | 1 MiB |
| Maximum headers | 64 |
| Maximum target length | 8192 bytes |
| Logging | Disabled |
| Maximum active log size | 8 MiB |
| Suspicion threshold | 10 rate-limited requests |
| Suspicion window | 5 seconds |

The client-key length and idle-timeout defaults belong to the lower-level `RateLimitConfig`; v0.2.0 does not expose dedicated `Shield` setter methods for them.

## 9. Lower-level components

Most applications should use `ms::Shield`. The following types are also available through the umbrella header for advanced integrations.

### `RateLimitConfig` and `RateLimiter`

```cpp
ms::RateLimitConfig config;
config.capacity = 50.0;
config.refill_per_second = 5.0;
config.max_clients = 1000;

ms::RateLimiter limiter(config);

const bool accepted = limiter.allow("client-001");
const auto stats = limiter.statistics();
const auto count = limiter.tracked_clients();
limiter.clear();
```

The lower-level `RateLimiter::allow(client_key, cost)` accepts an optional cost (default `1.0`). A cost must be finite, positive, and no greater than the bucket capacity. Invalid keys/costs are counted as invalid. The limiter is thread-safe for concurrent calls.

`RateLimitConfig` defaults:

- `capacity = 20.0`
- `refill_per_second = 5.0`
- `max_clients = 4096`
- `max_key_length = 128`
- `idle_timeout = 120` seconds

Invalid or excessive rate-limit settings are rejected with `std::invalid_argument` when constructing a RateLimiter; `Shield::protect()` catches setup failure and returns false.

### `GuardConfig` and `RequestGuard`

```cpp
ms::GuardConfig config;
config.max_payload_size = 1024U * 1024U;
config.max_header_count = 64;
config.max_target_length = 8192;

ms::RequestGuard guard(config);
const auto result = guard.inspect(metadata);
```

### `TokenBucket`

A low-level token bucket is available for custom admission logic:

```cpp
ms::TokenBucket bucket(10.0, 2.0); // capacity 10, refill 2 tokens/second
if (bucket.consume(1.0)) {
    // One token was consumed.
}
```

`TokenBucket` validates positive finite capacity and refill values and throws `std::invalid_argument` when they are invalid or exceed the hard maximum.

## 10. Thread-safety and lifecycle

- `RateLimiter` serializes client-map and token-bucket operations with a mutex; statistics use atomics.
- `EventLogger` serializes its timeline, timestamp assignment, event order, and flush operation with a mutex. Wall-clock seconds are clamped so a backwards system-clock adjustment cannot move the timeline backwards.
- `LogWriter` instances targeting the same normalized absolute path share a path state and mutex within one process, covering file-size checks, append, and rotation. The strictest positive size limit among those writers remains effective for the path-state lifetime.
- This path lock is process-local. Separate processes and different symlink/hard-link aliases can still race on the same underlying file.
- Configure a `Shield` before starting worker threads. Do not mutate configuration after `protect()`.
- Keep the `Shield` alive until all request-processing threads have stopped and been joined. Destruction concurrent with calls on the same object is unsupported.
- Logging is synchronous; thread safety does not imply non-blocking I/O.
- A limiter instance is process-local. Multiple processes or machines do not share buckets or counters.
## 11. Integration checklist

1. Create one long-lived `ms::Shield` for the intended protection scope.
2. Set limits based on the server's actual protocol and application requirements.
3. Call `protect()` once during startup.
4. Parse requests with independent parser limits and timeouts.
5. Supply a stable, trusted client key and accurate metadata.
6. Call `admit()` before expensive application work.
7. Treat rejection as an application decision; return an appropriate response in your server layer.
8. If enabled, ensure the log directory exists and protect log files.
9. Stop worker threads before destroying the `Shield`; call `flush_logs()` during orderly shutdown.

## 12. Build and test

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel 1
ctest --test-dir build --output-on-failure
```

MiniShield is header-only. The CMake target is `MiniShield::MiniShield`:

```cmake
add_subdirectory(path/to/MiniShield)
target_link_libraries(your_app PRIVATE MiniShield::MiniShield)
```

For a manual include-path integration, add the repository's `include/` directory and compile as C++20.
ThreadSanitizer can be enabled for the test executable with:

```bash
cmake -S . -B build-tsan -G Ninja -DCMAKE_BUILD_TYPE=Debug -DMINISHIELD_ENABLE_TSAN=ON
cmake --build build-tsan --parallel 1
ctest --test-dir build-tsan --output-on-failure
```

CMake first probes whether the current host can execute a small multi-threaded TSan binary. If that runtime probe fails, it warns and leaves the test targets uninstrumented so ordinary behavioral tests can still run. A passing CTest run in this fallback mode is **not** a race-detection result; use the Linux CI job for full TSan validation. Use a fresh build directory or clear `MINISHIELD_TSAN_RUNTIME_WORKS` in the CMake cache to retry after changing the toolchain.

## 13. Scope and limitations

MiniShield helps an application reject excessive or malformed requests after the surrounding server has identified a client and parsed enough metadata. It does not provide:

- Socket handling, HTTP parsing, TLS, connection management, or request routing.
- Distributed/shared rate limiting across workers or hosts.
- A guarantee against volumetric DDoS or upstream bandwidth exhaustion.
- Automatic bans, IP reputation, or proof that a client is malicious.
- Asynchronous logging, non-blocking request-path I/O, or cross-process file locking.

Deploy it alongside parser-level limits, connection caps, timeouts, reverse-proxy controls, and upstream network protection.

## 14. Agent Intervention Protocol (AIP) — v0.3.2

AIP is an optional module included with:

```cpp
#include <minishield/aip.hpp>
```

### Minimal activation

```cpp
ms::AIP aip;
const auto result = aip.activate();
if (!result) {
    // Inspect result.error and result.message().
}
```

Without a host access controller, `activate()` prepares only the local in-memory synthetic decoy and returns `AIPStatus::Prepared`. This does **not** redirect or isolate an external Agent.

### Host-enforced decoy access

The host adapter must enforce access at the actual Gateway/tool broker/runtime boundary. Every lifecycle operation is bound to the exact AIP `session_id`.

```cpp
class HostAccessController final : public ms::AIPAccessController {
public:
    bool enforce_decoy_only(std::string_view session_id) noexcept override {
        return gateway_.apply_decoy_only_policy(session_id);
    }

    std::optional<ms::AIPEnforcementReceipt>
    enforcement_receipt(std::string_view session_id) const override {
        return ms::AIPEnforcementReceipt{
            std::string(session_id),
            gateway_.policy_generation(session_id),
            {"tool-broker", "network-gateway"}
        };
    }

    bool enforcement_is_active(
        std::string_view session_id,
        const ms::AIPEnforcementReceipt& receipt) const noexcept override {
        return gateway_.policy_generation(session_id) == receipt.policy_generation &&
               gateway_.decoy_policy_is_active(session_id);
    }

    void block_session(std::string_view session_id) noexcept override {
        gateway_.deny_session(session_id);
    }

    bool block_session_confirmed(std::string_view session_id) noexcept override {
        block_session(session_id);
        return gateway_.session_is_blocked(session_id);
    }

private:
    Gateway& gateway_;
};
```

AIP accepts enforcement only when the receipt echoes the exact session ID, has a nonzero policy generation and lists unique printable access-surface identifiers, and the controller confirms that this same generation is active for this session. AIP exposes the declared coverage through `covered_access_surfaces()` and `policy_generation()`.

This is scoped host attestation, not proof about unknown APIs or routes outside those surfaces. The host must deny unregistered tools/routes at its actual trust boundary. During teardown, the controller must confirm that the same session is blocked. Missing receipts, stale policy generations, cross-session receipts or unconfirmed blocking fail closed.

The controller's methods run without AIP's state mutex. Lifecycle re-entry/concurrent transitions return `AIPError::OperationInProgress`. Prefer the `std::shared_ptr<AIPAccessController>` constructor for lifetime ownership; the reference constructor remains borrowed and the controller must outlive AIP.

### States and result

- `Inactive`: not activated.
- `Prepared`: local synthetic decoy prepared; external access is not enforced.
- `Enforced`: host adapter reports decoy-only access enforced.
`Failed`: validation or enforcement failed. Blocking is attempted; whether the host confirmed the block is conveyed separately by `AIPError::BlockUnconfirmed`.
- `Stopped`: deactivated; the host session remains blocked.

`AIPResult` exposes `error`, `status`, explicit boolean conversion, `enforced()`, and `message()`. It uses a C++20-compatible result type; no C++23 `std::expected` dependency is required.

### Decoy data and audit

The built-in decoy contains five static synthetic JSON resources and supports exact-path, read-only lookup through `read_decoy_resource(path)`. It has no filesystem writer, database server, code executor, socket listener, or network client. It is a data fixture, not a standalone network honeypot.

The host adapter calls `record_interaction(path, action)` after observing an interaction. The AIP object does not monitor external traffic itself.

- `audit_jsonl()`: bounded interaction and audit event records.
- `findings_jsonl()`: one JSONL record per unique finding ID.
- `audit_status()`: counts recorded/dropped audit events, findings recorded/dropped, and duplicate findings.

Supported finding statuses are `NEW`, `KNOWN`, `UPDATED`, `UNCONFIRMED`, and `NEEDS_REVIEW`. Duplicate IDs are omitted from the report after the first entry, while a duplicate-observation event is retained when audit capacity permits. Capacity overflow is observable through counters.

Intervention templates and JSON Schemas are stored in `aip/templates/` and `aip/schemas/`; matching prompt strings are available through `AIP::stop_and_handoff_prompt()` and `AIP::redirect_to_decoy_prompt()`.

### Default and hard resource bounds

Defaults: 128 audit events, 32 findings, 64 KiB audit output, and 512 bytes per field. Hard caps: 4096 events, 128 findings, 1 MiB audit output, and 1024 bytes per field. The session ID must fit the configured field limit. The findings output is bounded by the finding count and field-size caps.

### Lifecycle and concurrency

AIP uses a lifecycle-operation mutex and a separate state mutex. The host controller must outlive AIP when passed by reference; shared ownership is also supported. Stop and join host adapter workers before destroying AIP. Deactivation reports whether the host confirmed that the same session is blocked.

AIP is optional and does not alter the existing `ms::Shield` admission-control API.



## 15. UI Bridge — v0.3.2

Include the optional, framework-neutral API with:

```cpp
#include <minishield/ui.hpp>
```

The host application creates widgets and connects native GUI events to the bindings. MiniShield does not create windows, own an event loop, or provide HTTP/IPC endpoints.

### Buttons: built-in actions and custom callbacks

```cpp
ms::UIBridge ui(shield);

auto protect = ui.button("protect")
    .on_click(ms::action::enable_protection);

auto custom = ui.button("custom")
    .on_click([] {
        // Application-owned logic.
    });

auto combined = ui.button("combined")
    .on_click([] { prepare_application(); })
    .then(ms::action::enable_protection);
```

The GUI event handler calls `binding.click()`. Built-in actions are `enable_protection`, `disable_protection`, and `flush_logs`. `on_click()` replaces existing handlers on that binding; `then()` appends another. Callback exceptions are returned as `UIError::CallbackFailed`.

### Two-way toggle binding

```cpp
auto protection = ui.toggle("protection")
    .bind(ms::property::protection_enabled);

const bool current = protection.value(); // read on GUI refresh
const auto result = protection.set(gui_checked); // write from GUI event
```

The host toolkit controls its refresh cadence. A state change made elsewhere through `Shield::set_protection_enabled()` appears on the next `value()` read. The built-in v0.3.2 property is `protection_enabled`.

### Data for management panels

- `ui.protection_enabled()`: current protection state.
- `ui.statistics()`: request counter snapshot.
- `ui.logging_status()`: logging diagnostics snapshot.
- `ui.set_protection_enabled(bool)`: changes runtime protection state.
- `ui.flush_logs()`: flushes pending timeline records.

Runtime disable is denied by default. Applications must call `shield.allow_runtime_disable()` before `protect()` to opt in; use only when the host authenticates and authorizes the administrative UI. Disabling protection bypasses metadata validation and rate limiting; bypassed requests are not counted or logged.

The bridge provides no authentication or authorization. The host application must restrict who can invoke management actions and keep the `Shield` alive until all bindings and their callbacks have stopped.

See [UI Bridge Integration Guide](UI_BRIDGE.md) for toolkit connection examples and lifecycle details.


## v0.3.2 security hardening

- `Shield::protect()` now initializes limiter, request guard and optional logger transactionally. Invalid or excessive configuration fails closed and can be corrected before retrying.
- Runtime protection disable is denied by default. Applications must explicitly call `allow_runtime_disable()` before `protect()`; `set_protection_enabled(false)`, UI buttons and toggles all respect this gate.
- Rate limiter and request guard enforce hard upper limits. A full client table returns the distinct `RateLimitResult::ClientCapacityReached`; capacity-rejected keys are summarized as a global log event rather than entering the per-client timeline.
- Timeline eviction is LRU with O(1) lookup/eviction; the suspicion window is bounded. Log client keys escape control bytes and non-ASCII bytes as printable hex. Direct symlinks at the active log file path are rejected; the log parent directory must still be trusted and private.
- UI binding handlers are snapshotted under a mutex and callback invocations are serialized per binding. A toggle callback failure after a committed state change returns `UIError::CallbackFailedAfterCommit`.
- AIP enforcement now requires a scoped receipt containing a nonzero policy generation and the declared access surfaces. `EnforcedOnDeclaredSurfaces` is not a universal-isolation proof. Blocking must be confirmed through `block_session_confirmed()`; missing receipts and unconfirmed blocks fail closed.
- AIP controller calls are made without the AIP state mutex; lifecycle re-entry/concurrency returns `OperationInProgress`. A shared-ownership controller constructor is available.
- AIP audit JSONL includes a monotonic per-session sequence. Default session correlation IDs are unique within the process but are not authentication secrets. Invalid finding enums and undersized audit configurations are rejected.


### v0.3.2 security and lifecycle notes

- `RateLimitConfig`, `TokenBucket`, `RequestGuard`, and `IpTimeline` reject invalid or excessive limits rather than silently falling back to weaker defaults.
- Current hard limits: 16,384 tracked clients, 1,024 bytes per client key, 1,000,000 maximum token capacity/refill values, 16 MiB payload, 1,024 headers, 64 KiB target, and a 60-second suspicion window.
- `AIP::covered_access_surfaces()` and `AIP::policy_generation()` expose the current host-attested scope. The shared-pointer constructor owns the controller; the reference constructor remains borrowed and requires the controller to outlive AIP.
- `AIP::deactivate()` returns `AIPResult`; inspect it rather than assuming shutdown blocked the session.
- UI runtime disable requires `Shield::allow_runtime_disable()` before `protect()`. `UIError::Unauthorized` means a disable attempt was denied. `UIError::CallbackFailedAfterCommit` means a toggle's state changed but its callback threw.
- LogWriter rejects a direct symlink at the active file path. The parent directory must remain private; standard C++ stream APIs do not eliminate parent-directory races or provide cross-process coordination.
