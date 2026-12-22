#pragma once
#include "minishield/waf/core/types.hpp"

namespace minishield::waf {
class PolicyEngine {
public:
    [[nodiscard]] static Decision initial() noexcept {
        return Decision{Action::Allow, RiskLevel::Low, 0, ReasonCode::None, {}};
    }

    [[nodiscard]] static Decision merge(
        Decision current, ModuleResult candidate,
        std::string_view candidate_module) noexcept {
        if (action_priority(candidate.action) < 0 ||
            risk_priority(candidate.risk) < 0) {
            candidate = ModuleResult{
                Action::Error, RiskLevel::Critical, 0,
                ReasonCode::InvalidEngineDecision};
        }
        if (candidate.action == Action::Error) {
            candidate.risk = RiskLevel::Critical;
        }

        if (risk_priority(candidate.risk) > risk_priority(current.risk)) {
            current.risk = candidate.risk;
        }

        const int next_priority = action_priority(candidate.action);
        const int current_priority = action_priority(current.action);
        const bool wins_tie =
            next_priority == current_priority &&
            (current.module_id.empty() ||
             candidate_module < current.module_id ||
             (candidate_module == current.module_id &&
              candidate.rule_id != 0 &&
              (current.rule_id == 0 || candidate.rule_id < current.rule_id)));

        if (next_priority > current_priority || wins_tie) {
            current.action = candidate.action;
            current.rule_id = candidate.rule_id;
            current.reason = candidate.reason;
            current.module_id = candidate_module;
        }
        return current;
    }

private:
    [[nodiscard]] static int action_priority(Action action) noexcept {
        switch (action) {
            case Action::Allow: return 1;
            case Action::Monitor: return 2;
            case Action::Pending: return 3;
            case Action::Reject: return 4;
            case Action::Error: return 5;
        }
        return -1;
    }
    [[nodiscard]] static int risk_priority(RiskLevel risk) noexcept {
        switch (risk) {
            case RiskLevel::Low: return 1;
            case RiskLevel::Medium: return 2;
            case RiskLevel::High: return 3;
            case RiskLevel::Critical: return 4;
        }
        return -1;
    }
};
} // namespace minishield::waf
