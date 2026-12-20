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
        suspicion_count_ = rejected_count;
        suspicion_window_seconds_ = window_seconds ? window_seconds : 1;
        return *this;
    }

    // Finalizes configuration. Call once before processing requests.
    bool protect() {
        if (rate_limiter_) return true;

        rate_limiter_ = std::make_unique<RateLimiter>(config_.rate_limit);
        request_guard_ = RequestGuard(config_.request_guard);
        if (!log_path_.empty()) {
            logger_ = std::make_unique<EventLogger>(
                log_path_, log_max_file_bytes_, config_.rate_limit.max_clients,
                suspicion_count_, suspicion_window_seconds_);
        }
        protection_enabled_.store(true, std::memory_order_release);
        return true;
    }

    // Runtime switch intended for trusted, in-process management interfaces.
    // Disabling protection bypasses metadata checks and rate limiting.
    [[nodiscard]] bool set_protection_enabled(bool enabled) noexcept {
        if (!rate_limiter_) return false;
        protection_enabled_.store(enabled, std::memory_order_release);
        return true;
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

    [[nodiscard]] LoggingStatus logging_status() const noexcept {
        return logger_ ? logger_->status() : LoggingStatus{};
    }

private:
    static LogEvent to_log_event(RateLimitResult result) noexcept {
        switch (result) {
            case RateLimitResult::Accepted: return LogEvent::RequestAccepted;
            case RateLimitResult::RateLimited: return LogEvent::RateLimited;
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
};

} // namespace minishield

namespace ms = minishield;
