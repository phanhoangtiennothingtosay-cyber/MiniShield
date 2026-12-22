#pragma once
#include "minishield/core/config.hpp"
#include "minishield/waf/builtin/modules.hpp"
#include "minishield/waf/core/engine.hpp"
#include "minishield/waf/core/module_registry.hpp"
#include "minishield/waf/core/policy.hpp"
#include <atomic>
#include <cstddef>
#include <memory>
#include <string_view>

namespace minishield::waf {
class BuiltinWafEngine final : public IWafEngine {
public:
    explicit BuiltinWafEngine(WafLimits limits = {}) : limits_(limits) {
        (void)registry_.add(std::make_shared<RequestGuardModule>());
        (void)registry_.add(std::make_shared<HeaderValidationModule>());
    }
    [[nodiscard]] std::string_view name() const noexcept override {
        return "MiniShield Built-in WAF";
    }
    [[nodiscard]] bool add_module(std::shared_ptr<const IModule> module) {
        return !ready_.load(std::memory_order_acquire) &&
               registry_.add(std::move(module));
    }
    [[nodiscard]] bool replace_module(
        std::string_view old_id, std::shared_ptr<const IModule> replacement) {
        return !ready_.load(std::memory_order_acquire) &&
               registry_.replace(old_id, std::move(replacement));
    }
    [[nodiscard]] std::size_t module_count() const noexcept {
        return registry_.modules().size();
    }
    [[nodiscard]] bool initialize() override {
        if (ready_.load(std::memory_order_acquire)) return true;
        if (!valid_limits()) return false;
        registry_.seal();
        ready_.store(true, std::memory_order_release);
        return true;
    }
    void shutdown() noexcept override {
        ready_.store(false, std::memory_order_release);
    }
    [[nodiscard]] bool initialized() const noexcept {
        return ready_.load(std::memory_order_acquire);
    }
    [[nodiscard]] Decision inspect(const RequestView& request) const override {
        if (!ready_.load(std::memory_order_acquire))
            return Decision{Action::Error, RiskLevel::Critical, 0,
                            ReasonCode::EngineUnavailable, "builtin.engine"};

        const InspectionContext context{limits_};
        Decision decision = PolicyEngine::initial();
        for (const auto& module : registry_.modules()) {
            ModuleResult result;
            try {
                result = module->inspect(request, context);
            } catch (...) {
                result = ModuleResult{
                    module->required() ? Action::Error : Action::Monitor,
                    module->required() ? RiskLevel::Critical : RiskLevel::High,
                    0, ReasonCode::ModuleException};
            }
            if (result.action == Action::Error &&
                result.reason == ReasonCode::None)
                result.reason = ReasonCode::ModuleReportedError;
            decision = PolicyEngine::merge(decision, result, module->id());
        }
        return decision;
    }

private:
    [[nodiscard]] bool valid_limits() const noexcept {
        return limits_.max_method_length <= hard_max_waf_method_length &&
               limits_.max_scheme_length <= hard_max_waf_scheme_length &&
               limits_.max_authority_length <= hard_max_waf_authority_length &&
               limits_.max_protocol_length <= hard_max_waf_protocol_length &&
               limits_.max_header_count <= hard_max_header_count &&
               limits_.max_header_name_length <= hard_max_payload_size &&
               limits_.max_header_value_length <= hard_max_payload_size &&
               limits_.max_total_header_bytes <= hard_max_payload_size &&
               limits_.max_header_name_length <= limits_.max_total_header_bytes &&
               limits_.max_header_value_length <= limits_.max_total_header_bytes &&
               limits_.max_target_length <= hard_max_target_length &&
               limits_.max_body_bytes <= hard_max_payload_size;
    }

    WafLimits limits_;
    ModuleRegistry registry_;
    std::atomic<bool> ready_{false};
};
} // namespace minishield::waf
