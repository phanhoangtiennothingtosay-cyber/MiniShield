# MiniShield AIP — API and integration notes

## Purpose

AIP (Agent Intervention Prompt Library) provides versioned JSON intervention templates, a bounded synthetic decoy dataset, JSONL interaction records, and a findings handoff format. It does not embed or trust an AI model.

## Local-only activation

```cpp
#include <minishield/aip.hpp>

int main() {
    ms::AIP aip;
    const auto result = aip.activate();
    if (!result) return 1;

    // Prepared means local synthetic data is ready.
    // It does not mean an external Agent has been redirected.
    const auto resource = aip.read_decoy_resource("/environment/system.json");
    (void)resource;
    (void)aip.deactivate();
}
```

With no host controller, successful activation sets `AIPStatus::Prepared`. It does not redirect, block, or isolate an external Agent.

## Scoped host enforcement

A host adapter must do the real enforcement at the Gateway/tool broker/runtime boundary. It must block the original target and allow the synthetic decoy only on the access surfaces it actually controls.

```cpp
class GatewayController final : public ms::AIPAccessController {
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

The adapter must return a receipt containing the exact `session_id`, a nonzero policy generation, and one or more unique, printable access-surface identifiers. AIP validates that the receipt belongs to the current session and then calls `enforcement_is_active(session_id, receipt)` to re-confirm that the exact generation remains active before recording enforcement.

`AIPStatus::EnforcedOnDeclaredSurfaces` (also available through the compatibility alias `AIPStatus::Enforced`) means the host adapter attested that the returned policy generation is active on the listed surfaces. It is **not** proof that unknown APIs, subprocesses, direct filesystem access, other network clients, or any route outside those surfaces are blocked. The host must deny unregistered tools/routes at the actual trust boundary. A JSON prompt cannot do that.

If the adapter returns true but provides no valid receipt, AIP attempts to block the session and returns `EnforcementReceiptInvalid`. If blocking cannot be confirmed, it returns `BlockUnconfirmed`; it does not report an enforced or safely stopped state.

AIP calls host controller functions without holding its state mutex. Concurrent or re-entrant lifecycle calls return `OperationInProgress` rather than waiting recursively. Controller implementations may inspect `AIP::status()`, but must not recursively call `activate()` or `deactivate()` from enforcement callbacks.

Prefer shared controller ownership:

```cpp
auto controller = std::make_shared<GatewayController>(gateway);
ms::AIP aip(controller);
const auto result = aip.activate();
if (!result || !result.enforced()) {
    // Do not claim isolation.
}
const auto surfaces = aip.covered_access_surfaces();
const auto generation = aip.policy_generation();
```

The borrowed-reference constructor remains available, but the controller must outlive AIP. `deactivate()` returns an `AIPResult`; a successful result means the controller confirmed the session is blocked.

## Decoy resources

The decoy contains only fixed synthetic JSON resources. All paths are exact-match paths; traversal and unknown paths are rejected. Resources are read-only strings in memory. There is no filesystem writer, database engine, code execution, socket listener, or outbound network client.

`read_decoy_resource(path)` returns an optional `std::string_view` while the AIP instance is `Prepared` or `EnforcedOnDeclaredSurfaces`.

`record_interaction(path, action)` records a host-observed interaction only for known decoy paths. It does not create a server or monitor network traffic by itself.

## Findings handoff and audit

`add_finding(AIPFinding)` accepts bounded finding fields. A repeated `id` is returned as `Duplicate`; the finding appears once in `findings_jsonl()`, while a `FINDING_DUPLICATE` audit event records that another observation occurred. Invalid enum values are rejected rather than silently normalized.

Audit events contain a monotonically increasing per-session `sequence`, a wall-clock timestamp, and the generated session correlation ID. The session ID is for correlation, not authentication or authorization. It is not a secret or a cryptographic token.

`audit_jsonl()` and `findings_jsonl()` return JSON Lines strings. The host application is responsible for securely delivering or storing these strings. In-memory audit is bounded and is not tamper-proof durable evidence. If the findings cap is reached, `findings_dropped` is incremented and the addition is rejected.

## Resource limits

Default limits:

| Setting | Default |
|---|---:|
| Audit events | 128 |
| Findings | 32 |
| Audit output | 64 KiB |
| Maximum field length | 512 bytes |

Hard caps limit events to 4096, findings to 128, audit output to 1 MiB, and individual fields to 1024 bytes. Minimum field length is 64 bytes; the configured audit buffer must fit the fixed JSON overhead plus the session identifier. Invalid configurations fail activation.

## Prompt templates

- `AIP::stop_and_handoff_prompt()` returns the `STOP_AND_HANDOFF` JSON template.
- `AIP::redirect_to_decoy_prompt()` returns the `REDIRECT_TO_DECOY` JSON template.

Matching template files are stored in `aip/templates/`; JSON Schemas for intervention messages, findings, and audit events are in `aip/schemas/`. The C++ library does not parse or execute these prompt files.

## Lifecycle and concurrency

AIP serializes lifecycle transitions separately from state access. Host calls occur without the state mutex held. AIP methods serialize changes to internal audit/findings state with a mutex. Stop and join host adapter worker threads before destroying AIP. Use the shared controller constructor to avoid a dangling controller reference.

The decoy is not a security boundary around the host application by itself. Enforcement must occur at every real access boundary the host exposes to the Agent.
