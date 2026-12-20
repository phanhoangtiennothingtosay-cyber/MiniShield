#include <minishield/minishield.hpp>
#include <minishield/ui.hpp>

#include <cstdlib>
#include <iostream>
#include <stdexcept>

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
    ms::Shield shield;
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

    auto unknown = ui.button("unknown-action")
        .on_click(static_cast<ms::UIAction>(999));
    CHECK(unknown.click().error == ms::UIError::InvalidAction);

    std::cout << "MiniShield UI Bridge v0.3.1: all tests passed\n";
    return 0;
}
