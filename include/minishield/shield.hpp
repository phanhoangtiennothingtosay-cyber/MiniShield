#pragma once

#include "minishield/core/config.hpp"
#include "minishield/core/types.hpp"
#include "minishield/protection/rate_limiter.hpp"
#include "minishield/protection/request_guard.hpp"

#include <memory>
#include <stdexcept>
#include <string_view>

namespace minishield {

class Shield {
public:
    Shield() = default;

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

    // Finalizes configuration. Call once before handling requests.
    bool protect() {
        if (rate_limiter_) {
            return true;
        }

        rate_limiter_ = std::make_unique<RateLimiter>(config_.rate_limit);
        request_guard_ = RequestGuard(config_.request_guard);
        return true;
    }

    [[nodiscard]] bool allow(std::string_view client_key) {
        return rate_limiter_ && rate_limiter_->allow(client_key);
    }

    [[nodiscard]] GuardResult inspect(
        const RequestMetadata& request) const noexcept {
        return request_guard_.inspect(request);
    }

    // Recommended entry point: check request size limits, then rate limit.
    [[nodiscard]] bool admit(
        std::string_view client_key,
        const RequestMetadata& request) {
        if (!rate_limiter_) {
            return false;
        }

        if (request_guard_.inspect(request) != GuardResult::Accepted) {
            rate_limiter_->record_invalid();
            return false;
        }

        return rate_limiter_->allow(client_key);
    }

    [[nodiscard]] StatisticsSnapshot statistics() const noexcept {
        return rate_limiter_ ? rate_limiter_->statistics()
                             : StatisticsSnapshot{};
    }

    [[nodiscard]] std::size_t tracked_clients() const {
        return rate_limiter_ ? rate_limiter_->tracked_clients() : 0;
    }

private:
    void ensure_configurable() const {
        if (rate_limiter_) {
            throw std::logic_error(
                "MiniShield configuration is already finalized"
            );
        }
    }

    ShieldConfig config_{};
    RequestGuard request_guard_{};
    std::unique_ptr<RateLimiter> rate_limiter_;
};

} // namespace minishield

namespace ms = minishield;
