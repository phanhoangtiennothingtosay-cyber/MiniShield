#pragma once
#include "minishield/waf/adapters/http11.hpp"
#include "minishield/waf/adapters/http2.hpp"
#include "minishield/waf/adapters/http3.hpp"
#include "minishield/waf/builtin/engine.hpp"
#include "minishield/waf/core/audit.hpp"
#include "minishield/waf/core/engine.hpp"
#include "minishield/waf/core/module.hpp"
#include "minishield/waf/core/module_registry.hpp"
#include "minishield/waf/core/policy.hpp"
#include "minishield/waf/core/protocol_adapter.hpp"
#include "minishield/waf/core/types.hpp"
#include "minishield/waf/proxy.hpp"
#include <atomic>
#include <memory>
#include <utility>

namespace minishield::waf {
class WafFirewall {
public:
    WafFirewall() : engine_(std::make_unique<BuiltinWafEngine>()) {}
    explicit WafFirewall(std::unique_ptr<IWafEngine> engine)
        : engine_(std::move(engine)) {}
    ~WafFirewall() { shutdown(); }

    WafFirewall(const WafFirewall&) = delete;
    WafFirewall& operator=(const WafFirewall&) = delete;

    [[nodiscard]] BuiltinWafEngine* builtin_engine() noexcept {
        if (ready_.load(std::memory_order_acquire)) return nullptr;
        return dynamic_cast<BuiltinWafEngine*>(engine_.get());
    }

    [[nodiscard]] bool use_engine(std::unique_ptr<IWafEngine> engine) {
        if (ready_.load(std::memory_order_acquire) || !engine) return false;
        engine_ = std::move(engine);
        return true;
    }

    // Configure the audit sink before initialize(). A sink is optional.
    [[nodiscard]] bool set_audit_sink(std::shared_ptr<IAuditSink> sink) {
        if (ready_.load(std::memory_order_acquire)) return false;
        audit_sink_ = std::move(sink);
        return true;
    }

    [[nodiscard]] std::uint64_t audit_failures() const noexcept {
        return audit_failures_.load(std::memory_order_relaxed);
    }

    [[nodiscard]] bool initialize() noexcept {
        if (ready_.load(std::memory_order_acquire)) return true;
        if (!engine_) return false;
        try {
            if (!engine_->initialize()) {
                engine_->shutdown();
                return false;
            }
            ready_.store(true, std::memory_order_release);
            return true;
        } catch (...) {
            engine_->shutdown();
            ready_.store(false, std::memory_order_release);
            return false;
        }
    }

    void shutdown() noexcept {
        const bool was_ready = ready_.exchange(false, std::memory_order_acq_rel);
        if (was_ready && engine_) engine_->shutdown();
    }

    [[nodiscard]] bool initialized() const noexcept {
        return ready_.load(std::memory_order_acquire);
    }

    [[nodiscard]] Decision inspect(const RequestView& request) const noexcept {
        Decision result = unavailable(ReasonCode::EngineUnavailable);
        if (ready_.load(std::memory_order_acquire) && engine_) {
            try {
                result = engine_->inspect(request);
                if (!known_action(result.action) || !known_risk(result.risk)) {
                    result = unavailable(ReasonCode::InvalidEngineDecision);
                } else if (result.action == Action::Error) {
                    result.risk = RiskLevel::Critical;
                }
            } catch (...) {
                result = unavailable(ReasonCode::EngineException);
            }
        }
        emit_audit(request, result);
        return result;
    }

private:
    [[nodiscard]] static bool known_action(Action action) noexcept {
        switch (action) {
            case Action::Allow: case Action::Monitor: case Action::Reject:
            case Action::Pending: case Action::Error: return true;
        }
        return false;
    }
    [[nodiscard]] static bool known_risk(RiskLevel risk) noexcept {
        switch (risk) {
            case RiskLevel::Low: case RiskLevel::Medium:
            case RiskLevel::High: case RiskLevel::Critical: return true;
        }
        return false;
    }
    [[nodiscard]] static Decision unavailable(ReasonCode reason) noexcept {
        return Decision{Action::Error, RiskLevel::Critical, 0, reason, "waf.firewall"};
    }

    void emit_audit(const RequestView& request, const Decision& decision) const noexcept {
        if (!audit_sink_) return;
        const WafAuditEvent event{
            request.request_id,
            request.version,
            decision.action,
            decision.risk,
            decision.reason,
            decision.rule_id,
            decision.module_id,
            request.client.authenticated ? request.client.stable_key : std::string_view{},
            request.headers.size(),
            request.body.total_bytes_seen
        };
        try {
            audit_sink_->record(event);
        } catch (...) {
            // Audit failure must never change or bypass the security decision.
            audit_failures_.fetch_add(1, std::memory_order_relaxed);
        }
    }

    // Configuration and lifecycle changes must finish before request workers
    // start. Stop and join workers before shutdown, engine replacement, or
    // destruction; inspect() and audit sink record() may run concurrently after
    // initialize(). The sink must be thread-safe.
    std::unique_ptr<IWafEngine> engine_;
    std::shared_ptr<IAuditSink> audit_sink_;
    mutable std::atomic<std::uint64_t> audit_failures_{0};
    std::atomic<bool> ready_{false};
};
} // namespace minishield::waf
