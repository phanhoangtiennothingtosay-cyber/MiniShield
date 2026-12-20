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

    // The controller must outlive this AIP instance. It must control the
    // complete access path used by the external Agent.
    explicit AIP(AIPAccessController& controller, AIPConfig config = {})
        : config_(std::move(config)), controller_(&controller) {}

    ~AIP() {
        try {
            deactivate();
        } catch (...) {
            // Destruction must not throw. Access-controller methods are noexcept.
        }
    }

    AIP(const AIP&) = delete;
    AIP& operator=(const AIP&) = delete;
    AIP(AIP&&) = delete;
    AIP& operator=(AIP&&) = delete;

    // Without a host access controller this prepares a local decoy only.
    // It does not redirect or isolate an external Agent.
    [[nodiscard]] AIPResult activate() {
        std::lock_guard<std::mutex> lock(mutex_);

        if (status_ == AIPStatus::Stopped) {
            return {AIPError::AlreadyStopped, status_};
        }
        if (status_ == AIPStatus::Prepared || status_ == AIPStatus::Enforced) {
            return {AIPError::None, status_};
        }
        if (!detail::valid_aip_config(config_)) {
            if (controller_ != nullptr) controller_->block_session();
            status_ = AIPStatus::Failed;
            return {AIPError::InvalidConfiguration, status_};
        }

        if (controller_ != nullptr) {
            if (!controller_->enforce_decoy_only()) {
                controller_->block_session();
                status_ = AIPStatus::Failed;
                return {AIPError::AccessGateRejected, status_};
            }
            status_ = AIPStatus::Enforced;
        } else {
            status_ = AIPStatus::Prepared;
        }
        return {AIPError::None, status_};
    }

    // Fail closed: when a controlled session is stopped, the host controller
    // must keep the session blocked rather than restore the original target.
    void deactivate() {
        std::lock_guard<std::mutex> lock(mutex_);
        if (status_ == AIPStatus::Prepared || status_ == AIPStatus::Enforced) {
            if (controller_ != nullptr) controller_->block_session();
            status_ = AIPStatus::Stopped;
        }
    }

    [[nodiscard]] AIPStatus status() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return status_;
    }

    [[nodiscard]] bool enforced() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return status_ == AIPStatus::Enforced;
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

    // Call this from the host's decoy adapter after an interaction is observed.
    // Unknown paths are rejected; the decoy is read-only and has no code executor.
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
        line.reserve(128U + config_.session_id.size() + event.size() +
                     resource.size() + action.size());
        line += "{\"timestamp_unix_ms\":";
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
        ++audit_status_.events_recorded;
        return true;
    }

    AIPConfig config_;
    AIPAccessController* controller_ = nullptr;
    mutable std::mutex mutex_;
    AIPStatus status_ = AIPStatus::Inactive;
    std::vector<AIPFinding> findings_;
    std::string audit_jsonl_;
    AIPAuditStatus audit_status_{};
};

} // namespace minishield
