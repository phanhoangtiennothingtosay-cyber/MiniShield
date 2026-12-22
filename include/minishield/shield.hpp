#pragma once

#include "minishield/core/config.hpp"
#include "minishield/core/types.hpp"
#include "minishield/logging/event_logger.hpp"
#include "minishield/protection/rate_limiter.hpp"
#include "minishield/protection/request_guard.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace minishield {

class Shield {
public:
    Shield() = default;

    // Stop and join all threads using this object before destruction.
    ~Shield() {
        if (logger_) logger_->flush();
    }

    Shield(const Shield&) = delete;
    Shield& operator=(const Shield&) = delete;

    Shield& rate_limit(double capacity, double refill_per_second) {
        ensure_configurable();
        config_.rate_limit.capacity = capacity;
        config_.rate_limit.refill_per_second = refill_per_second;
        return *this;
    }

    Shield& max_clients(std::size_t count) {
        ensure_configurable();
        config_.rate_limit.max_clients = count;
        return *this;
    }

    Shield& max_payload(std::size_t bytes) {
        ensure_configurable();
        config_.request_guard.max_payload_size = bytes;
        return *this;
    }

    Shield& max_headers(std::size_t count) {
        ensure_configurable();
        config_.request_guard.max_header_count = count;
        return *this;
    }

    Shield& max_target(std::size_t bytes) {
        ensure_configurable();
        config_.request_guard.max_target_length = bytes;
        return *this;
    }

    Shield& log_to(std::string path,
                   std::size_t max_file_bytes = 8U * 1024U * 1024U) {
        ensure_configurable();
        log_path_ = std::move(path);
        log_max_file_bytes_ = max_file_bytes;
        return *this;
    }

    Shield& suspicion_threshold(std::uint64_t rejected_count,
                                std::uint64_t window_seconds) {
        ensure_configurable();
        const auto effective_window = window_seconds ? window_seconds : 1;
        if (effective_window > hard_max_suspicion_window_seconds) {
            throw std::invalid_argument("suspicion window exceeds MiniShield hard limit");
        }
        suspicion_count_ = rejected_count;
        suspicion_window_seconds_ = effective_window;
        return *this;
    }

    // Runtime disable is denied by default. Applications must explicitly opt
    // in before protect() and expose this only through trusted administration.
    Shield& allow_runtime_disable(bool allow = true) {
        ensure_configurable();
        allow_runtime_disable_ = allow;
        return *this;
    }

    // Finalizes configuration. Call once before processing requests.
    bool protect() {
        if (rate_limiter_) return true;

        // Transactional initialization: nothing becomes visible until every
        // component, including optional logging, has been constructed.
        try {
            if ((!log_path_.empty() && log_max_file_bytes_ == 0) ||
                config_.request_guard.max_payload_size > hard_max_payload_size ||
                config_.request_guard.max_header_count > hard_max_header_count ||
                config_.request_guard.max_target_length > hard_max_target_length) {
                return false;
            }
            auto limiter = std::make_unique<RateLimiter>(config_.rate_limit);
            RequestGuard guard(config_.request_guard);
            std::unique_ptr<EventLogger> logger;
            if (!log_path_.empty()) {
                logger = std::make_unique<EventLogger>(
                    log_path_, log_max_file_bytes_, config_.rate_limit.max_clients,
                    suspicion_count_, suspicion_window_seconds_);
            }

            rate_limiter_ = std::move(limiter);
            request_guard_ = guard;
            logger_ = std::move(logger);
            protection_enabled_.store(true, std::memory_order_release);
            return true;
        } catch (...) {
            protection_enabled_.store(false, std::memory_order_release);
            return false;
        }
    }

    // Runtime switch intended for trusted, in-process management interfaces.
    // Disabling protection bypasses metadata checks and rate limiting.
    [[nodiscard]] bool set_protection_enabled(bool enabled) noexcept {
        if (!rate_limiter_ || (!enabled && !allow_runtime_disable_)) return false;
        protection_enabled_.store(enabled, std::memory_order_release);
        return true;
    }

    [[nodiscard]] bool initialized() const noexcept {
        return rate_limiter_ != nullptr;
    }

    [[nodiscard]] bool runtime_disable_allowed() const noexcept {
        return allow_runtime_disable_;
    }

    [[nodiscard]] bool protection_enabled() const noexcept {
        return rate_limiter_ != nullptr &&
               protection_enabled_.load(std::memory_order_acquire);
    }

    [[nodiscard]] bool allow(std::string_view client_key) {
        if (!rate_limiter_) return false;
        if (!protection_enabled_.load(std::memory_order_acquire)) return true;

        const auto result = rate_limiter_->check(client_key);
        if (logger_) logger_->record(client_key, to_log_event(result));
        return result == RateLimitResult::Accepted;
    }

    [[nodiscard]] GuardResult inspect(
        const RequestMetadata& request) const noexcept {
        return request_guard_.inspect(request);
    }

    [[nodiscard]] bool admit(std::string_view client_key,
                             const RequestMetadata& request) {
        if (!rate_limiter_) return false;
        if (!protection_enabled_.load(std::memory_order_acquire)) return true;

        if (request_guard_.inspect(request) != GuardResult::Accepted) {
            rate_limiter_->record_invalid();
            if (logger_) logger_->record(client_key, LogEvent::InvalidRequest);
            return false;
        }

        const auto result = rate_limiter_->check(client_key);
        if (logger_) logger_->record(client_key, to_log_event(result));
        return result == RateLimitResult::Accepted;
    }

    [[nodiscard]] StatisticsSnapshot statistics() const noexcept {
        return rate_limiter_ ? rate_limiter_->statistics()
                             : StatisticsSnapshot{};
    }

    [[nodiscard]] std::size_t tracked_clients() const {
        return rate_limiter_ ? rate_limiter_->tracked_clients() : 0;
    }

    void flush_logs() {
        if (logger_) logger_->flush();
    }

    // Called by the optional WAF audit adapter. No-op when logging is disabled.
    void record_waf_event(std::string_view client_key,
                          std::uint64_t request_id,
                          std::string_view action,
                          std::string_view risk,
                          std::string_view module_id,
                          std::uint32_t rule_id,
                          std::uint16_t reason_code,
                          std::uint8_t protocol) {
        if (logger_) {
            logger_->record_waf_event(client_key, request_id, action, risk,
                                      module_id, rule_id, reason_code, protocol);
        }
    }

    [[nodiscard]] LoggingStatus logging_status() const noexcept {
        return logger_ ? logger_->status() : LoggingStatus{};
    }

private:
    static LogEvent to_log_event(RateLimitResult result) noexcept {
        switch (result) {
            case RateLimitResult::Accepted: return LogEvent::RequestAccepted;
            case RateLimitResult::RateLimited: return LogEvent::RateLimited;
            case RateLimitResult::ClientCapacityReached: return LogEvent::ClientCapacityReached;
            case RateLimitResult::Invalid: return LogEvent::InvalidRequest;
        }
        return LogEvent::InvalidRequest;
    }

    void ensure_configurable() const {
        if (rate_limiter_) {
            throw std::logic_error(
                "MiniShield configuration is already finalized");
        }
    }

    ShieldConfig config_{};
    RequestGuard request_guard_{};
    std::unique_ptr<RateLimiter> rate_limiter_;
    std::unique_ptr<EventLogger> logger_;
    std::atomic<bool> protection_enabled_{false};
    std::string log_path_;
    std::size_t log_max_file_bytes_ = 8U * 1024U * 1024U;
    std::uint64_t suspicion_count_ = 10;
    std::uint64_t suspicion_window_seconds_ = 5;
    bool allow_runtime_disable_ = false;
};

} // namespace minishield

namespace ms = minishield;
