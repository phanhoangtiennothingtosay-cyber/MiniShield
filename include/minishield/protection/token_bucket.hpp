#pragma once

#include "minishield/core/types.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>

namespace minishield {

class TokenBucket {
public:
    TokenBucket(double capacity, double refill_per_second,
                Clock::time_point now = Clock::now()) noexcept
        : capacity_(capacity),
          refill_per_second_(refill_per_second),
          tokens_(capacity),
          last_refill_(now) {}

    [[nodiscard]] bool consume(
        double cost,
        Clock::time_point now = Clock::now()) noexcept {
        refill(now);

        if (!std::isfinite(cost) || cost <= 0.0 || tokens_ < cost) {
            return false;
        }

        tokens_ -= cost;
        return true;
    }

private:
    void refill(Clock::time_point now) noexcept {
        const double elapsed =
            std::chrono::duration<double>(now - last_refill_).count();

        if (elapsed > 0.0) {
            tokens_ = std::min(
                capacity_,
                tokens_ + elapsed * refill_per_second_
            );
            last_refill_ = now;
        }
    }

    double capacity_;
    double refill_per_second_;
    double tokens_;
    Clock::time_point last_refill_;
};

} // namespace minishield
