#include <minishield/minishield.hpp>

#include <chrono>
#include <cstdint>
#include <iostream>
#include <string>

int main() {
    using namespace minishield;

    constexpr std::uint64_t total_requests = 10'000;
    constexpr std::uint64_t valid_clients = 99;
    constexpr std::uint64_t requests_per_client = 100;
    constexpr std::uint64_t invalid_requests = 100;
    constexpr std::uint64_t per_client_capacity = 30;
    constexpr std::uint64_t expected_accepted =
        valid_clients * per_client_capacity;
    constexpr std::uint64_t expected_rate_limited =
        valid_clients * (requests_per_client - per_client_capacity);

    static_assert(valid_clients * requests_per_client + invalid_requests ==
                  total_requests);
    static_assert(expected_accepted + expected_rate_limited +
                  invalid_requests == total_requests);

    Shield shield;
    shield.rate_limit(
              static_cast<double>(per_client_capacity), 1.0e-9)
          .max_clients(128);

    if (!shield.protect()) {
        std::cerr << "FAIL: Shield initialization failed\n";
        return 1;
    }

    const auto started = std::chrono::steady_clock::now();

    // 9,900 valid requests: 99 independent clients, 100 requests each.
    for (std::uint64_t client = 0; client < valid_clients; ++client) {
        const std::string key = "load-client-" + std::to_string(client);
        for (std::uint64_t request = 0; request < requests_per_client; ++request) {
            (void)shield.allow(key);
        }
    }

    // 100 invalid requests complete the exact 10,000-request campaign.
    for (std::uint64_t request = 0; request < invalid_requests; ++request) {
        (void)shield.allow("");
    }

    const auto elapsed = std::chrono::steady_clock::now() - started;
    const auto elapsed_ns =
        std::chrono::duration_cast<std::chrono::nanoseconds>(elapsed).count();
    const auto stats = shield.statistics();
    const auto tracked = shield.tracked_clients();

    const bool totals_match =
        stats.accepted == expected_accepted &&
        stats.rejected == expected_rate_limited &&
        stats.invalid == invalid_requests &&
        stats.accepted + stats.rejected + stats.invalid == total_requests;

    const bool client_bound_holds = tracked == valid_clients &&
                                    tracked <= 128;

    std::cout << "MiniShield v0.3.2 — 10,000 request simulation\n"
              << "submitted=" << total_requests << '\n'
              << "accepted=" << stats.accepted << '\n'
              << "rate_limited=" << stats.rejected << '\n'
              << "invalid=" << stats.invalid << '\n'
              << "tracked_clients=" << tracked << "/128\n"
              << "elapsed_ms=" << (static_cast<double>(elapsed_ns) / 1.0e6)
              << '\n';

    if (!totals_match) {
        std::cerr << "FAIL: request accounting does not match expected totals\n";
        return 1;
    }
    if (!client_bound_holds) {
        std::cerr << "FAIL: tracked-client bound or expected client count violated\n";
        return 1;
    }

    std::cout << "PASS: all 10,000 requests accounted for exactly\n";
    return 0;
}
