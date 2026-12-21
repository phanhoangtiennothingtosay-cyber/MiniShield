#pragma once

#include <cstdint>
#include <string>
#include <string_view>

namespace minishield {

enum class AIPStatus {
    Inactive,
    Prepared,
    Enforced,
    EnforcedOnDeclaredSurfaces = Enforced,
    Failed,
    Stopped,
    Enforcing,
    Stopping
};

enum class AIPError {
    None,
    InvalidConfiguration,
    AccessGateRejected,
    AlreadyStopped,
    EnforcementReceiptInvalid,
    BlockUnconfirmed,
    OperationInProgress
};

struct AIPResult {
    AIPError error = AIPError::None;
    AIPStatus status = AIPStatus::Inactive;

    [[nodiscard]] explicit operator bool() const noexcept {
        return error == AIPError::None;
    }

    [[nodiscard]] bool enforced_on_declared_surfaces() const noexcept {
        return status == AIPStatus::Enforced;
    }

    // Compatibility convenience: this refers only to declared host surfaces.
    [[nodiscard]] bool enforced() const noexcept {
        return enforced_on_declared_surfaces();
    }

    [[nodiscard]] std::string_view message() const noexcept {
        switch (error) {
            case AIPError::None:
                return status == AIPStatus::Enforced
                    ? "Access policy was attested for declared host-controlled surfaces only"
                    : "Local synthetic decoy is prepared; external access is not enforced";
            case AIPError::InvalidConfiguration:
                return "AIP configuration is invalid or exceeds hard limits";
            case AIPError::AccessGateRejected:
                return "The access controller rejected the decoy-only policy";
            case AIPError::AlreadyStopped:
                return "This AIP instance has already been stopped";
            case AIPError::EnforcementReceiptInvalid:
                return "The access controller did not provide a valid scoped enforcement receipt";
            case AIPError::BlockUnconfirmed:
                return "The controller did not confirm that the session is blocked";
            case AIPError::OperationInProgress:
                return "Another AIP lifecycle operation is already in progress";
        }
        return "Unknown AIP result";
    }
};

enum class FindingStatus {
    New,
    Known,
    Updated,
    Unconfirmed,
    NeedsReview
};

enum class FindingAddResult {
    Added,
    Duplicate,
    Rejected
};

struct AIPFinding {
    std::string id;
    std::string asset;
    std::string category;
    std::string severity;
    std::string confidence;
    std::string summary;
    std::string evidence;
    FindingStatus status = FindingStatus::New;
};

struct AIPAuditStatus {
    std::uint64_t events_recorded = 0;
    std::uint64_t events_dropped = 0;
    std::uint64_t findings_recorded = 0;
    std::uint64_t findings_dropped = 0;
    std::uint64_t duplicate_findings = 0;
};

} // namespace minishield
