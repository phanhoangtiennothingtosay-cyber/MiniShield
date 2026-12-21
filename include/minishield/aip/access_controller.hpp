#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace minishield {

// A receipt is an adapter's attestation about the access surfaces it actually
// controls. It is deliberately scoped; it is NOT proof of routes outside the
// host integration or a universal isolation guarantee.
struct AIPEnforcementReceipt {
    std::uint64_t policy_generation = 0;
    std::vector<std::string> covered_surfaces;
};

class AIPAccessController {
public:
    virtual ~AIPAccessController() = default;

    // Must atomically install a policy that denies the original target and
    // routes this session only to the isolated decoy on controlled surfaces.
    [[nodiscard]] virtual bool enforce_decoy_only() noexcept = 0;

    // Returning no receipt is fail-closed. Implementations must enumerate all
    // access surfaces covered by this adapter and return a nonzero generation.
    [[nodiscard]] virtual std::optional<AIPEnforcementReceipt>
    enforcement_receipt() const {
        return std::nullopt;
    }

    // Re-check that this exact policy generation remains active immediately
    // before AIP reports enforcement. The host must bind this check to the
    // current session and controller's actual enforcement point.
    [[nodiscard]] virtual bool
    enforcement_is_active(const AIPEnforcementReceipt&) const noexcept {
        return false;
    }

    // Legacy blocking hook. It must never restore the original target.
    virtual void block_session() noexcept = 0;

    // New confirmation hook. Legacy adapters still block, but cannot claim
    // confirmation until they override this method and attest success.
    [[nodiscard]] virtual bool block_session_confirmed() noexcept {
        block_session();
        return false;
    }
};

} // namespace minishield
