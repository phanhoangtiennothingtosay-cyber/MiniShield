#pragma once

#include "minishield/core/config.hpp"
#include "minishield/core/types.hpp"
#include "minishield/protection/token_bucket.hpp"
#include "minishield/tracking/statistics.hpp"

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <mutex>
#include <string>
#include <string_view>
#include <stdexcept>
#include <chrono>
#include <unordered_map>
#include <utility>

namespace minishield {

class RateLimiter {
private:
    struct ClientState {
        TokenBucket bucket;
        Clock::time_point last_seen;

        ClientState(const RateLimitConfig& config, Clock::time_point now)
            : bucket(config.capacity, config.refill_per_second, now),
              last_seen(now) {}
    };

    static RateLimitConfig validate(RateLimitConfig config) {
        if (!std::isfinite(config.capacity) ||
            !std::isfinite(config.refill_per_second) ||
            config.capacity <= 0.0 ||
            config.refill_per_second <= 0.0 ||
            config.capacity > hard_max_rate_value ||
            config.refill_per_second > hard_max_rate_value ||
            config.max_clients == 0 ||
            config.max_clients > hard_max_tracked_clients ||
            config.max_key_length == 0 ||
            config.max_key_length > hard_max_client_key_length ||
            config.idle_timeout.count() <= 0 ||
            config.idle_timeout > std::chrono::hours(24 * 30)) {
            throw std::invalid_argument("MiniShield rate-limit configuration is invalid or exceeds hard limits");
        }
        return config;
    }

    void cleanup_expired(Clock::time_point now) {
        for (auto it = clients_.begin(); it != clients_.end();) {
            if (now - it->second.last_seen > config_.idle_timeout) {
                it = clients_.erase(it);
                statistics_.record_evicted();
            } else {
                ++it;
            }
        }
    }

public:
    explicit RateLimiter(RateLimitConfig config = {})
        : config_(validate(config)) {
        // Avoid a potentially huge eager allocation from user-supplied limits.
        clients_.reserve(std::min<std::size_t>(config_.max_clients, 1024));
    }

    // Detailed result preserves the legacy bool API while distinguishing invalid input.
    [[nodiscard]] RateLimitResult check(std::string_view client_key, double cost = 1.0) {
        if (client_key.empty() || client_key.size() > config_.max_key_length ||
            !std::isfinite(cost) || cost <= 0.0 || cost > config_.capacity) {
            statistics_.record_invalid();
            return RateLimitResult::Invalid;
        }

        std::lock_guard<std::mutex> lock(mutex_);
        const auto now = Clock::now();
        std::string owned_key(client_key);
        auto it = clients_.find(owned_key);
        if (it == clients_.end()) {
            if (!cleanup_initialized_ ||
                now - last_cleanup_ >= std::chrono::seconds(1)) {
                cleanup_expired(now);
                last_cleanup_ = now;
                cleanup_initialized_ = true;
            }
            if (clients_.size() >= config_.max_clients) {
                statistics_.record_rejected();
                return RateLimitResult::ClientCapacityReached;
            }
            it = clients_.emplace(
                std::move(owned_key), ClientState(config_, now)).first;
        }

        it->second.last_seen = now;
        if (!it->second.bucket.consume(cost, now)) {
            statistics_.record_rejected();
            return RateLimitResult::RateLimited;
        }
        statistics_.record_accepted();
        return RateLimitResult::Accepted;
    }

    [[nodiscard]] bool allow(std::string_view client_key, double cost = 1.0) {
        return check(client_key, cost) == RateLimitResult::Accepted;
    }

    void record_invalid() noexcept {
        statistics_.record_invalid();
    }

    [[nodiscard]] StatisticsSnapshot statistics() const noexcept {
        return statistics_.snapshot();
    }

    [[nodiscard]] std::size_t tracked_clients() const {
        std::lock_guard<std::mutex> lock(mutex_);
        return clients_.size();
    }

    void clear() {
        std::lock_guard<std::mutex> lock(mutex_);
        clients_.clear();
    }

private:
    RateLimitConfig config_;
    mutable std::mutex mutex_;
    std::unordered_map<std::string, ClientState> clients_;
    Clock::time_point last_cleanup_{};
    bool cleanup_initialized_ = false;
    Statistics statistics_;
};

} // namespace minishield
