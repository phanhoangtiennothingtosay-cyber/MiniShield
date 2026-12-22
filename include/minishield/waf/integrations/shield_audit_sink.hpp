#pragma once
#include "minishield/shield.hpp"
#include "minishield/waf/core/audit.hpp"
#include <cstdint>
#include <string_view>

namespace minishield::waf {

class ShieldAuditSink final : public IAuditSink {
public:
    // The referenced Shield must outlive this sink and all WAF request workers.
    explicit ShieldAuditSink(Shield& shield) noexcept : shield_(shield) {}

    void record(const WafAuditEvent& event) override {
        shield_.record_waf_event(
            event.authenticated_client_key,
            event.request_id,
            action_name(event.action),
            risk_name(event.risk),
            event.module_id,
            event.rule_id,
            static_cast<std::uint16_t>(event.reason),
            static_cast<std::uint8_t>(event.protocol));
    }

private:
    [[nodiscard]] static std::string_view action_name(Action action) noexcept {
        switch (action) {
            case Action::Allow: return "ALLOW";
            case Action::Monitor: return "MONITOR";
            case Action::Reject: return "REJECT";
            case Action::Pending: return "PENDING";
            case Action::Error: return "ERROR";
        }
        return "UNKNOWN";
    }

    [[nodiscard]] static std::string_view risk_name(RiskLevel risk) noexcept {
        switch (risk) {
            case RiskLevel::Low: return "LOW";
            case RiskLevel::Medium: return "MEDIUM";
            case RiskLevel::High: return "HIGH";
            case RiskLevel::Critical: return "CRITICAL";
        }
        return "UNKNOWN";
    }

    Shield& shield_;
};

} // namespace minishield::waf
