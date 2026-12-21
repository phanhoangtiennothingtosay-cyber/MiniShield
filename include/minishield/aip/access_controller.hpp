#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace minishield {

// Host attestation scoped to exactly one AIP session and a set of declared
// access surfaces. This is not proof about routes outside the host boundary.
struct AIPEnforcementReceipt {
    std::string session_id;
    std::uint64_t policy_generation = 0;
    std::vector<std::string> covered_surfaces;
};

class AIPAccessController {
public:
    virtual ~AIPAccessController() = default;

    // All operations are explicitly session-scoped. The host must install the
    // decoy-only policy for this exact session and deny its original target.
    [[nodiscard]] virtual bool
    enforce_decoy_only(std::string_view session_id) noexcept = 0;

    [[nodiscard]] virtual std::optional<AIPEnforcementReceipt>
    enforcement_receipt(std::string_view session_id) const = 0;

    // Re-check that the exact receipt still describes the active policy for
    // this session immediately before AIP reports enforcement.
    [[nodiscard]] virtual bool enforcement_is_active(
        std::string_view session_id,
        const AIPEnforcementReceipt& receipt) const noexcept = 0;

    // Blocking must be scoped to the same session and must never restore the
    // original target route.
    virtual void block_session(std::string_view session_id) noexcept = 0;

    // Default implementation requests blocking but refuses to claim it was
    // confirmed. Adapters must override and verify the blocked state.
    [[nodiscard]] virtual bool
    block_session_confirmed(std::string_view session_id) noexcept {
        block_session(session_id);
        return false;
    }
};

} // namespace minishield
