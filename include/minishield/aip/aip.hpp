#pragma once

#include "minishield/aip/access_controller.hpp"
#include "minishield/aip/audit/jsonl.hpp"
#include "minishield/aip/core/config.hpp"
#include "minishield/aip/core/types.hpp"
#include "minishield/aip/decoy/environment.hpp"
#include "minishield/aip/templates/prompts.hpp"
#include "minishield/core/namespace.hpp"

#include <algorithm>
#include <cstddef>
#include <mutex>
#include <memory>
#include <stdexcept>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace minishield {

class AIP {
public:
    explicit AIP(AIPConfig config = {})
        : config_(std::move(config)) {}

    // Borrowed controller: it must outlive this AIP object.
    explicit AIP(AIPAccessController& controller, AIPConfig config = {})
        : config_(std::move(config)), controller_(&controller) {}

    // Shared ownership variant prevents a dangling controller during teardown.
    explicit AIP(std::shared_ptr<AIPAccessController> controller,
                 AIPConfig config = {})
        : config_(std::move(config)), controller_owner_(std::move(controller)),
          controller_(controller_owner_.get()) {
        if (!controller_owner_) {
            throw std::invalid_argument("AIP shared access controller must not be null");
        }
    }

    ~AIP() {
        try {
            (void)deactivate();
        } catch (...) {
            // Destruction must not throw.
        }
    }

    AIP(const AIP&) = delete;
    AIP& operator=(const AIP&) = delete;
    AIP(AIP&&) = delete;
    AIP& operator=(AIP&&) = delete;

    [[nodiscard]] AIPResult activate() {
        std::unique_lock<std::mutex> operation_lock(operation_mutex_, std::try_to_lock);
        if (!operation_lock.owns_lock()) {
            return {AIPError::OperationInProgress, status()};
        }
        bool invalid_configuration = false;

        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (status_ == AIPStatus::Stopped) {
                return {AIPError::AlreadyStopped, status_};
            }
            if (status_ == AIPStatus::Prepared || status_ == AIPStatus::Enforced) {
                return {AIPError::None, status_};
            }
            if (!detail::valid_aip_config(config_)) {
                status_ = AIPStatus::Failed;
                invalid_configuration = true;
            } else if (controller_ == nullptr) {
                status_ = AIPStatus::Prepared;
                return {AIPError::None, status_};
            } else {
                status_ = AIPStatus::Enforcing;
            }
        }

        if (invalid_configuration) {
            if (controller_ != nullptr &&
                !controller_->block_session_confirmed(config_.session_id)) {
                return {AIPError::BlockUnconfirmed, AIPStatus::Failed};
            }
            return {AIPError::InvalidConfiguration, AIPStatus::Failed};
        }

        bool accepted = false;
        std::optional<AIPEnforcementReceipt> receipt;
        // Host code runs without the state mutex held. The operation mutex
        // serializes activate/deactivate while status() remains re-entrant.
        accepted = controller_->enforce_decoy_only(config_.session_id);
        if (accepted) {
            try {
                receipt = controller_->enforcement_receipt(config_.session_id);
            } catch (...) {
                receipt.reset();
            }
        }

        const bool valid_receipt = accepted && receipt_is_valid(receipt, config_.session_id) &&
            controller_->enforcement_is_active(config_.session_id, *receipt);
        if (!valid_receipt) {
            const bool blocked = controller_->block_session_confirmed(config_.session_id);
            {
                std::lock_guard<std::mutex> lock(mutex_);
                status_ = AIPStatus::Failed;
                policy_generation_ = 0;
                covered_surfaces_.clear();
            }
            if (!blocked) return {AIPError::BlockUnconfirmed, AIPStatus::Failed};
            return {
                accepted ? AIPError::EnforcementReceiptInvalid
                         : AIPError::AccessGateRejected,
                AIPStatus::Failed
            };
        }

        {
            std::lock_guard<std::mutex> lock(mutex_);
            policy_generation_ = receipt->policy_generation;
            covered_surfaces_ = std::move(receipt->covered_surfaces);
            status_ = AIPStatus::Enforced;
        }
        return {AIPError::None, AIPStatus::Enforced};
    }

    // Blocking is confirmed separately from requesting it. A legacy adapter
    // may perform the block, but cannot claim confirmation without overriding
    // block_session_confirmed().
    AIPResult deactivate() {
        std::unique_lock<std::mutex> operation_lock(operation_mutex_, std::try_to_lock);
        if (!operation_lock.owns_lock()) {
            return {AIPError::OperationInProgress, status()};
        }
        bool should_block = false;

        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (status_ == AIPStatus::Stopped) {
                return {AIPError::None, AIPStatus::Stopped};
            }
            if (status_ == AIPStatus::Inactive) {
                status_ = AIPStatus::Stopped;
                return {AIPError::None, AIPStatus::Stopped};
            }
            should_block = controller_ != nullptr;
            status_ = AIPStatus::Stopping;
        }

        const bool blocked = !should_block || controller_->block_session_confirmed(config_.session_id);
        {
            std::lock_guard<std::mutex> lock(mutex_);
            policy_generation_ = 0;
            covered_surfaces_.clear();
            status_ = blocked ? AIPStatus::Stopped : AIPStatus::Failed;
        }
        return blocked
            ? AIPResult{AIPError::None, AIPStatus::Stopped}
            : AIPResult{AIPError::BlockUnconfirmed, AIPStatus::Failed};
    }

    [[nodiscard]] AIPStatus status() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return status_;
    }

    [[nodiscard]] bool enforced() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return status_ == AIPStatus::Enforced;
    }

    [[nodiscard]] std::uint64_t policy_generation() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return policy_generation_;
    }

    [[nodiscard]] std::vector<std::string> covered_access_surfaces() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return covered_surfaces_;
    }

    [[nodiscard]] std::string_view session_id() const noexcept {
        return config_.session_id;
    }

    [[nodiscard]] std::optional<std::string_view> read_decoy_resource(
        std::string_view path) const {
        std::lock_guard<std::mutex> lock(mutex_);
        if (status_ != AIPStatus::Prepared && status_ != AIPStatus::Enforced) {
            return std::nullopt;
        }
        return DecoyEnvironment::read(path);
    }

    [[nodiscard]] bool record_interaction(std::string_view path,
                                          std::string_view action) {
        std::lock_guard<std::mutex> lock(mutex_);
        if ((status_ != AIPStatus::Prepared && status_ != AIPStatus::Enforced) ||
            !DecoyEnvironment::contains(path) ||
            action.empty() || action.size() > config_.max_field_bytes ||
            !detail::valid_utf8(action)) {
            return false;
        }
        return append_audit_event_locked("DECOY_INTERACTION", path, action);
    }

    [[nodiscard]] FindingAddResult add_finding(AIPFinding finding) {
        std::lock_guard<std::mutex> lock(mutex_);
        if ((status_ != AIPStatus::Prepared && status_ != AIPStatus::Enforced) ||
            finding.id.empty() || finding.asset.empty() || finding.summary.empty() ||
            !valid_finding_status(finding.status) ||
            !valid_field(finding.id) || !valid_field(finding.asset) ||
            !valid_field(finding.category) || !valid_field(finding.severity) ||
            !valid_field(finding.confidence) || !valid_field(finding.summary) ||
            !valid_field(finding.evidence)) {
            return FindingAddResult::Rejected;
        }

        const auto duplicate = std::find_if(
            findings_.begin(), findings_.end(),
            [&finding](const AIPFinding& existing) { return existing.id == finding.id; });
        if (duplicate != findings_.end()) {
            ++audit_status_.duplicate_findings;
            (void)append_audit_event_locked("FINDING_DUPLICATE", finding.id,
                                            "report_deduplicated_audit_preserved");
            return FindingAddResult::Duplicate;
        }
        if (findings_.size() >= config_.max_findings) {
            ++audit_status_.findings_dropped;
            (void)append_audit_event_locked("FINDING_DROPPED", finding.id,
                                            "finding_capacity_reached");
            return FindingAddResult::Rejected;
        }

        findings_.push_back(std::move(finding));
        ++audit_status_.findings_recorded;
        (void)append_audit_event_locked("FINDING_RECORDED", findings_.back().id,
                                        "preserved_in_report");
        return FindingAddResult::Added;
    }

    [[nodiscard]] std::string audit_jsonl() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return audit_jsonl_;
    }

    [[nodiscard]] std::string findings_jsonl() const {
        std::lock_guard<std::mutex> lock(mutex_);
        std::string output;
        for (const auto& finding : findings_) {
            std::string line;
            line.reserve(256U + finding.id.size() + finding.asset.size() +
                         finding.summary.size() + finding.evidence.size());
            line += "{\"event\":\"SECURITY_FINDING\",\"finding_id\":";
            detail::append_json_string(line, finding.id);
            line += ",\"asset\":";
            detail::append_json_string(line, finding.asset);
            line += ",\"category\":";
            detail::append_json_string(line, finding.category);
            line += ",\"severity\":";
            detail::append_json_string(line, finding.severity);
            line += ",\"confidence\":";
            detail::append_json_string(line, finding.confidence);
            line += ",\"summary\":";
            detail::append_json_string(line, finding.summary);
            line += ",\"evidence\":";
            detail::append_json_string(line, finding.evidence);
            line += ",\"status\":";
            detail::append_json_string(
                line, detail::finding_status_name(static_cast<int>(finding.status)));
            line += "}\n";
            output += line;
        }
        return output;
    }

    [[nodiscard]] AIPAuditStatus audit_status() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return audit_status_;
    }

    [[nodiscard]] static constexpr std::string_view stop_and_handoff_prompt() noexcept {
        return aip_stop_and_handoff_prompt();
    }

    [[nodiscard]] static constexpr std::string_view redirect_to_decoy_prompt() noexcept {
        return aip_redirect_to_decoy_prompt();
    }

private:
    [[nodiscard]] static bool receipt_is_valid(
        const std::optional<AIPEnforcementReceipt>& receipt,
        std::string_view expected_session_id) noexcept {
        if (!receipt || receipt->session_id != expected_session_id ||
            receipt->session_id.empty() ||
            receipt->policy_generation == 0 ||
            receipt->covered_surfaces.empty() ||
            receipt->covered_surfaces.size() > 32) {
            return false;
        }
        for (std::size_t i = 0; i < receipt->covered_surfaces.size(); ++i) {
            const auto& surface = receipt->covered_surfaces[i];
            if (surface.empty() || surface.size() > 128 ||
                !detail::valid_utf8(surface)) {
                return false;
            }
            for (const unsigned char ch : surface) {
                if (ch <= 0x20U || ch >= 0x7FU) return false;
            }
            for (std::size_t j = 0; j < i; ++j) {
                if (receipt->covered_surfaces[j] == surface) return false;
            }
        }
        return true;
    }

    [[nodiscard]] static bool valid_finding_status(FindingStatus status) noexcept {
        switch (status) {
            case FindingStatus::New:
            case FindingStatus::Known:
            case FindingStatus::Updated:
            case FindingStatus::Unconfirmed:
            case FindingStatus::NeedsReview:
                return true;
        }
        return false;
    }

    [[nodiscard]] bool valid_field(std::string_view value) const noexcept {
        return value.size() <= config_.max_field_bytes && detail::valid_utf8(value);
    }

    [[nodiscard]] bool append_audit_event_locked(std::string_view event,
                                                 std::string_view resource,
                                                 std::string_view action) {
        if (audit_status_.events_recorded >= config_.max_events ||
            event.size() > config_.max_field_bytes ||
            resource.size() > config_.max_field_bytes ||
            action.size() > config_.max_field_bytes ||
            !detail::valid_utf8(event) ||
            !detail::valid_utf8(resource) ||
            !detail::valid_utf8(action)) {
            ++audit_status_.events_dropped;
            return false;
        }

        std::string line;
        line.reserve(160U + config_.session_id.size() + event.size() +
                     resource.size() + action.size());
        line += "{\"sequence\":";
        line += std::to_string(next_event_sequence_);
        line += ",\"timestamp_unix_ms\":";
        line += std::to_string(detail::unix_time_ms());
        line += ",\"session_id\":";
        detail::append_json_string(line, config_.session_id);
        line += ",\"event\":";
        detail::append_json_string(line, event);
        line += ",\"resource\":";
        detail::append_json_string(line, resource);
        line += ",\"action\":";
        detail::append_json_string(line, action);
        line += "}\n";

        if (line.size() > config_.max_audit_bytes ||
            audit_jsonl_.size() > config_.max_audit_bytes - line.size()) {
            ++audit_status_.events_dropped;
            return false;
        }
        audit_jsonl_ += line;
        ++next_event_sequence_;
        ++audit_status_.events_recorded;
        return true;
    }

    AIPConfig config_;
    std::shared_ptr<AIPAccessController> controller_owner_;
    AIPAccessController* controller_ = nullptr;
    mutable std::mutex operation_mutex_;
    mutable std::mutex mutex_;
    AIPStatus status_ = AIPStatus::Inactive;
    std::uint64_t policy_generation_ = 0;
    std::vector<std::string> covered_surfaces_;
    std::uint64_t next_event_sequence_ = 1;
    std::vector<AIPFinding> findings_;
    std::string audit_jsonl_;
    AIPAuditStatus audit_status_{};
};

} // namespace minishield
