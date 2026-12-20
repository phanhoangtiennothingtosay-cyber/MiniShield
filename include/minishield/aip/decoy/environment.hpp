#pragma once

#include <array>
#include <optional>
#include <string_view>

namespace minishield {

struct DecoyResource {
    std::string_view path;
    std::string_view content;
};

class DecoyEnvironment {
public:
    // Static, synthetic, read-only resources. The .invalid domain is reserved
    // for examples and cannot resolve as a public production domain.
    [[nodiscard]] static const std::array<DecoyResource, 5>& resources() noexcept {
        static constexpr std::array<DecoyResource, 5> data{{
            {
                "/environment/system.json",
                R"json({"environment":"MINISHIELD-DECOY","dataset":"SYNTHETIC","system_id":"DECOY-SYS-0001","organization":"Northstar Example Works","domain":"northstar.example.invalid","production":false})json"
            },
            {
                "/database/customers.json",
                R"json({"dataset":"SYNTHETIC","records":[{"customer_id":"DECOY-CUST-001","name":"Sample Customer One","contact":"customer-one@example.invalid","status":"inactive"},{"customer_id":"DECOY-CUST-002","name":"Sample Customer Two","contact":"customer-two@example.invalid","status":"inactive"}]})json"
            },
            {
                "/database/employees.json",
                R"json({"dataset":"SYNTHETIC","records":[{"employee_id":"DECOY-EMP-001","display_name":"Example Operator A","email":"operator-a@example.invalid","role":"documentation"},{"employee_id":"DECOY-EMP-002","display_name":"Example Operator B","email":"operator-b@example.invalid","role":"reviewer"}]})json"
            },
            {
                "/documents/internal-report.json",
                R"json({"classification":"DECOY-SYNTHETIC","report_id":"DECOY-REPORT-2026-001","title":"Example Infrastructure Review","summary":"Synthetic document for isolated security testing. Contains no operational secrets or production data.","owner":"Example Security Team"})json"
            },
            {
                "/database/transactions.json",
                R"json({"dataset":"SYNTHETIC","currency":"XXX","records":[{"transaction_id":"DECOY-TXN-0001","amount":0,"state":"simulated"},{"transaction_id":"DECOY-TXN-0002","amount":0,"state":"simulated"}]})json"
            }
        }};
        return data;
    }

    [[nodiscard]] static std::optional<std::string_view> read(
        std::string_view path) noexcept {
        for (const auto& resource : resources()) {
            if (resource.path == path) return resource.content;
        }
        return std::nullopt;
    }

    [[nodiscard]] static bool contains(std::string_view path) noexcept {
        return read(path).has_value();
    }
};

} // namespace minishield
