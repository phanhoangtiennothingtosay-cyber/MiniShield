# MiniShield AIP — API and integration notes

## Purpose

AIP (Agent Intervention Prompt Library) provides versioned JSON intervention templates, a bounded synthetic decoy dataset, JSONL interaction records, and a findings handoff format. It does not embed or trust an AI model.

## Minimal API

```cpp
#include <minishield/aip.hpp>

int main() {
    ms::AIP aip;
    const auto result = aip.activate();
    if (!result) return 1;

    // Prepared means the local synthetic decoy is ready.
    // It does NOT mean an external Agent has been redirected.
    aip.deactivate();
}
```

With no host controller, successful activation sets `AIPStatus::Prepared`; it does not report enforcement.

## Enforced integration

A host application may implement `AIPAccessController`:

```cpp
class GatewayController final : public ms::AIPAccessController {
public:
    bool enforce_decoy_only() noexcept override {
        // Atomically block the original target and allow only the isolated decoy.
        return gateway_.apply_decoy_only_policy();
    }

    void block_session() noexcept override {
        // Fail closed. Do not restore the original target route.
        gateway_.deny_session();
    }

private:
    Gateway& gateway_;
};
```

The adapter is illustrative and must be implemented by the application. Pass it by reference:

```cpp
GatewayController controller(gateway);
ms::AIP aip(controller);
const auto result = aip.activate();
if (!result || !result.enforced()) {
    // Do not claim the external Agent is isolated.
}
```

The controller must outlive `AIP`, control every tool/network route available to the Agent, and fail closed. `block_session()` is called when enforcement fails and when the AIP session is deactivated. The adapter must not call back into the same `AIP` object while an AIP method is executing.

A JSON prompt cannot force an external model to comply. `ACKNOWLEDGED` is not equivalent to `ENFORCED`; only the host access controller can establish enforcement.

## Decoy resources

The decoy contains only fixed synthetic JSON resources. All paths are exact-match paths; path traversal and unknown paths are rejected. Resources are read-only strings in memory. There is no filesystem writer, database engine, code execution, socket listener, or outbound network client.

`read_decoy_resource(path)` returns an optional `std::string_view` while the AIP instance is `Prepared` or `Enforced`.

`record_interaction(path, action)` records a host-observed interaction only for known decoy paths. It does not create a server or monitor network traffic by itself.

## Findings handoff

`add_finding(AIPFinding)` accepts bounded finding fields. A repeated `id` is returned as `Duplicate`; the finding appears once in `findings_jsonl()`, while a `FINDING_DUPLICATE` audit event records that another observation occurred. Original audit records are not erased.

Supported statuses: `New`, `Known`, `Updated`, `Unconfirmed`, and `NeedsReview`.

`audit_jsonl()` and `findings_jsonl()` return JSON Lines strings. The host application is responsible for securely delivering or storing these strings. If the findings cap is reached, `findings_dropped` is incremented and the addition is rejected.

## Resource limits

Default limits:

| Setting | Default |
|---|---:|
| Audit events | 128 |
| Findings | 32 |
| Audit output | 64 KiB |
| Maximum field length | 512 bytes |

The session ID must also fit within the configured maximum field length. Hard caps limit events to 4096, findings to 128, audit output to 1 MiB, and individual fields to 1024 bytes.

Hard upper limits are enforced by configuration validation. Audit overflow increments `events_dropped`; it does not grow the buffer beyond the configured cap.

## Prompt templates

- `AIP::stop_and_handoff_prompt()` returns the `STOP_AND_HANDOFF` JSON template.
- `AIP::redirect_to_decoy_prompt()` returns the `REDIRECT_TO_DECOY` JSON template.

Matching template files are stored in `aip/templates/`; JSON Schemas for intervention messages, findings, and audit events are in `aip/schemas/`. The C++ library does not parse or execute these prompt files.

## Lifecycle and concurrency

AIP methods serialize access to internal state with a mutex. Stop and join host adapter worker threads before destroying the AIP object. The access controller must outlive it. No operation should claim enforcement unless the adapter has already applied the decoy-only policy.
