#include <minishield/minishield.hpp>
#include <minishield/ui.hpp>

#include <atomic>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <thread>
#include <vector>

namespace {

void check(bool condition, const char* expression, int line) {
    if (!condition) {
        std::cerr << "CHECK failed at line " << line << ": "
                  << expression << '\n';
        std::exit(EXIT_FAILURE);
    }
}

#define CHECK(condition) check((condition), #condition, __LINE__)

} // namespace

int main() {
    // Runtime disable is denied unless explicitly configured before protect().
    ms::Shield restricted;
    CHECK(restricted.protect());
    ms::UIBridge restricted_ui(restricted);
    auto denied_stop = restricted_ui.button("deny-stop")
        .on_click(ms::action::disable_protection);
    CHECK(denied_stop.click().error == ms::UIError::Unauthorized);
    CHECK(restricted.protection_enabled());

    ms::Shield shield;
    CHECK(shield.allow_runtime_disable());
    ms::UIBridge ui(shield);

    // Built-in actions require an initialized Shield.
    auto early_action = ui.button("protect")
        .on_click(ms::action::enable_protection);
    CHECK(early_action.click().error == ms::UIError::NotInitialized);

    // Custom callbacks work independently of built-in Shield actions.
    int custom_calls = 0;
    auto custom = ui.button("custom").on_click([&custom_calls] {
        ++custom_calls;
    });
    CHECK(static_cast<bool>(custom.click()));
    CHECK(custom_calls == 1);

    CHECK(shield.protect());
    CHECK(shield.protection_enabled());

    auto protect = ui.button("protect")
        .on_click(ms::action::enable_protection);
    auto stop = ui.button("stop")
        .on_click(ms::action::disable_protection);

    CHECK(static_cast<bool>(stop.click()));
    CHECK(!shield.protection_enabled());
    CHECK(static_cast<bool>(protect.click()));
    CHECK(shield.protection_enabled());

    // Disabling protection explicitly bypasses admission checks and counters.
    ms::RequestMetadata oversized;
    oversized.payload_size = 10U * 1024U * 1024U;
    const auto before_bypass = shield.statistics();
    CHECK(static_cast<bool>(stop.click()));
    CHECK(!shield.protection_enabled());
    CHECK(shield.admit("client-disabled", oversized));
    CHECK(shield.allow(""));
    const auto after_bypass = shield.statistics();
    CHECK(after_bypass.accepted == before_bypass.accepted);
    CHECK(after_bypass.rejected == before_bypass.rejected);
    CHECK(after_bypass.invalid == before_bypass.invalid);
    CHECK(static_cast<bool>(protect.click()));
    CHECK(shield.protection_enabled());

    int changed_to = -1;
    auto protection_toggle = ui.toggle("protection-toggle")
        .bind(ms::property::protection_enabled)
        .on_change([&changed_to](bool enabled) {
            changed_to = enabled ? 1 : 0;
        });

    CHECK(protection_toggle.bound());
    CHECK(protection_toggle.value());
    CHECK(static_cast<bool>(protection_toggle.set(false)));
    CHECK(!shield.protection_enabled());
    CHECK(changed_to == 0);

    // Outside changes appear on the next read/GUI refresh.
    CHECK(shield.set_protection_enabled(true));
    CHECK(protection_toggle.value());
    CHECK(static_cast<bool>(protection_toggle.set(true)));
    CHECK(changed_to == 1);

    // The bridge exposes value snapshots for dashboard panels.
    CHECK(shield.allow("client-stats"));
    const auto stats = ui.statistics();
    CHECK(stats.accepted == shield.statistics().accepted);
    CHECK(ui.protection_enabled());
    CHECK(ui.logging_status().write_failures == 0);

    // Custom and built-in handlers may be composed.
    bool prepared = false;
    auto sequence = ui.button("sequence")
        .on_click([&prepared] { prepared = true; })
        .then(ms::action::disable_protection);
    CHECK(static_cast<bool>(sequence.click()));
    CHECK(prepared);
    CHECK(!shield.protection_enabled());

    auto flush = ui.button("flush")
        .on_click(ms::action::flush_logs);
    CHECK(static_cast<bool>(flush.click()));

    auto invalid = ui.button("");
    CHECK(invalid.click().error == ms::UIError::InvalidWidgetId);
    auto no_handler = ui.button("no-handler");
    CHECK(no_handler.click().error == ms::UIError::NoHandler);
    auto unbound = ui.toggle("unbound-toggle");
    CHECK(unbound.set(true).error == ms::UIError::UnboundProperty);

    auto throwing = ui.button("throws").on_click([] {
        throw std::runtime_error("user callback failure");
    });
    CHECK(throwing.click().error == ms::UIError::CallbackFailed);

    auto callback_failed_after_commit = ui.toggle("toggle-callback-fails")
        .bind(ms::property::protection_enabled)
        .on_change([](bool) { throw std::runtime_error("post-commit callback failure"); });
    CHECK(callback_failed_after_commit.set(false).error ==
          ms::UIError::CallbackFailedAfterCommit);
    CHECK(!shield.protection_enabled());
    CHECK(shield.set_protection_enabled(true));

    // Concurrent clicks use immutable handler snapshots.
    std::atomic<int> concurrent_calls{0};
    auto concurrent_button = ui.button("concurrent")
        .on_click([&concurrent_calls] {
            concurrent_calls.fetch_add(1, std::memory_order_relaxed);
        });
    std::vector<std::thread> clickers;
    for (int i = 0; i < 4; ++i) {
        clickers.emplace_back([&concurrent_button] {
            for (int n = 0; n < 250; ++n) {
                CHECK(static_cast<bool>(concurrent_button.click()));
            }
        });
    }
    for (auto& clicker : clickers) clicker.join();
    CHECK(concurrent_calls.load(std::memory_order_relaxed) == 1000);

    auto unknown = ui.button("unknown-action")
        .on_click(static_cast<ms::UIAction>(999));
    CHECK(unknown.click().error == ms::UIError::InvalidAction);

    std::cout << "MiniShield UI Bridge v0.3.1: all tests passed\n";
    return 0;
}
