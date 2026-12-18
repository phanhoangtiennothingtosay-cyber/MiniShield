#include <minishield/minishield.hpp>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

inline void check(bool condition, const char* expression, int line) {
    if (!condition) {
        std::cerr << "CHECK failed at line " << line << ": "
                  << expression << '\n';
        std::exit(EXIT_FAILURE);
    }
}

#define CHECK(condition) check((condition), #condition, __LINE__)

int main() {
    using namespace minishield;

    RateLimitConfig rate_config;
    rate_config.capacity = 3.0;
    rate_config.refill_per_second = 0.01;
    rate_config.max_clients = 16;

    RateLimiter limiter(rate_config);
    CHECK(limiter.allow("client-A"));
    CHECK(limiter.allow("client-A"));
    CHECK(limiter.allow("client-A"));
    CHECK(!limiter.allow("client-A"));
    CHECK(limiter.allow("client-B"));

    RequestGuard guard;
    RequestMetadata request;
    request.payload_size = 1024;
    request.header_count = 10;
    request.target_length = 100;
    CHECK(guard.inspect(request) == GuardResult::Accepted);

    request.payload_size = 2U * 1024U * 1024U;
    CHECK(guard.inspect(request) == GuardResult::PayloadTooLarge);

    Shield shield;
    shield.rate_limit(30.0, 10.0)
          .max_clients(128)
          .max_payload(1024U * 1024U)
          .max_headers(64)
          .max_target(8192);
    CHECK(shield.protect());

    RequestMetadata valid_request;
    valid_request.payload_size = 512;
    valid_request.header_count = 8;
    valid_request.target_length = 128;
    CHECK(shield.admit("client-C", valid_request));

    valid_request.payload_size = 2U * 1024U * 1024U;
    CHECK(!shield.admit("client-C", valid_request));

    const auto stats = limiter.statistics();
    CHECK(stats.accepted == 4);
    CHECK(stats.rejected == 1);

    // Concurrent callers share one limiter safely.
    RateLimitConfig concurrent_config;
    concurrent_config.capacity = 1000.0;
    concurrent_config.refill_per_second = 1.0;
    RateLimiter concurrent_limiter(concurrent_config);

    std::vector<std::thread> workers;
    for (int i = 0; i < 4; ++i) {
        workers.emplace_back([&concurrent_limiter, i] {
            const std::string key = "worker-" + std::to_string(i);
            for (int n = 0; n < 100; ++n) {
                (void)concurrent_limiter.allow(key);
            }
        });
    }
    for (auto& worker : workers) {
        worker.join();
    }

    CHECK(concurrent_limiter.statistics().accepted == 400);

    // Hybrid logging: event records, per-second IP summary and suspicion marker.
    const std::string log_path = "minishield-test.log";
    std::filesystem::remove(log_path);
    Shield logged;
    logged.rate_limit(1.0, 0.001)
          .max_clients(16)
          .log_to(log_path, 1024U * 1024U)
          .suspicion_threshold(3, 5);
    CHECK(logged.protect());

    RequestMetadata log_request;
    CHECK(logged.admit("198.51.100.7", log_request));
    for (int i = 0; i < 4; ++i) {
        CHECK(!logged.admit("198.51.100.7", log_request));
    }
    logged.flush_logs();

    std::ifstream log_input(log_path);
    CHECK(static_cast<bool>(log_input));
    std::string log_text((std::istreambuf_iterator<char>(log_input)),
                         std::istreambuf_iterator<char>());
    CHECK(log_text.find("REQUEST_ACCEPTED") != std::string::npos);
    CHECK(log_text.find("RATE_LIMITED") != std::string::npos);
    CHECK(log_text.find("SUSPICIOUS_ACTIVITY") != std::string::npos);
    CHECK(log_text.find("IP_SECOND") != std::string::npos);
    CHECK(log_text.find("198.51.100.7") != std::string::npos);
    log_input.close();
    std::filesystem::remove(log_path);

    std::cout << "MiniShield v0.2.0: all tests passed\n";
    return 0;
}
