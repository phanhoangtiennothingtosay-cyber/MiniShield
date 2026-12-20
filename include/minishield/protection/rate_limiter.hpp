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

    static RateLimitConfig normalize(RateLimitConfig config) {
        if (!std::isfinite(config.capacity) ||
            !std::isfinite(config.refill_per_second) ||
            config.capacity <= 0.0 ||
            config.refill_per_second <= 0.0 ||
            config.max_clients == 0 ||
            config.max_key_length == 0 ||
            config.idle_timeout.count() <= 0) {
            return RateLimitConfig{};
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
        : config_(normalize(config)) {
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
            if (clients_.size() >= config_.max_clients) cleanup_expired(now);
            if (clients_.size() >= config_.max_clients) {
                statistics_.record_rejected();
                return RateLimitResult::RateLimited;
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
    Statistics statistics_;
};

} // namespace minishield
