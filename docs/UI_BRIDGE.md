# MiniShield UI Bridge — v0.3.2

The UI Bridge lets an application connect its own GUI widgets to MiniShield. It does not create windows, render controls, run an event loop, or depend on a GUI framework.

Use any toolkit you prefer, such as Qt, Dear ImGui, GTK, or a Flutter native host layer. The host application owns the widgets and connects their events to the C++ bindings.

## 1. Include and setup

~~~cpp
#include <minishield/minishield.hpp>
#include <minishield/ui.hpp>

int main() {
    ms::Shield shield;
    shield.rate_limit(30.0, 10.0).max_clients(2048);
    // Enable only when this GUI is a trusted administrative surface.
    shield.allow_runtime_disable();
    shield.protect();

    ms::UIBridge ui(shield);
}
~~~

Create the bridge after configuring and initializing the Shield. Keep the Shield alive for as long as any binding can call it.

## 2. Bind GUI buttons to built-in actions

~~~cpp
auto protect_button = ui.button("protect")
    .on_click(ms::action::enable_protection);

auto stop_button = ui.button("stop")
    .on_click(ms::action::disable_protection);

auto flush_button = ui.button("flush-logs")
    .on_click(ms::action::flush_logs);
~~~

Connect the toolkit's native click event to the binding's click() method. A Qt integration, for example, can connect a QPushButton::clicked signal to a lambda that calls protect_button.click(). MiniShield does not include or link Qt.

~~~cpp
const auto result = protect_button.click();
if (!result) {
    // Display result.message() in the GUI.
}
~~~

Supported built-in actions:

| Action | Effect |
|---|---|
| ms::action::enable_protection | Enables request metadata checks and rate limiting |
| ms::action::disable_protection | Bypasses request metadata checks and rate limiting |
| ms::action::flush_logs | Flushes pending log timeline records |

Disabling protection is an explicit bypass: allow() and admit() return true without applying the guard or rate limiter. It is denied by default. To enable it, call shield.allow_runtime_disable() before protect(). Do so only when every path to this administrative action is authenticated and authorized by the host. Bypassed requests are not added to rate-limit statistics or request logs.

## 3. Register custom C++ callbacks

~~~cpp
auto export_button = ui.button("export-report")
    .on_click([&report_service] {
        report_service.export_report();
    });

auto combined_button = ui.button("prepare-and-protect")
    .on_click([&application] {
        application.prepare_runtime();
    })
    .then(ms::action::enable_protection);
~~~

on_click() replaces previously registered handlers on that binding. then() appends another handler. Handlers run in order and stop when a built-in action returns an error. User callback exceptions are caught and returned as UIError::CallbackFailed.

Callbacks must not outlive objects they capture by reference. Bindings own their callable objects, but they do not own services or references captured by the callback.

## 4. Two-way toggle binding

~~~cpp
auto protection_toggle = ui.toggle("protection")
    .bind(ms::property::protection_enabled)
    .on_change([](bool enabled) {
        // Update a label or other host-application state.
    });

// GUI event: write the user's new toggle state into MiniShield.
const auto result = protection_toggle.set(gui_checked);

// GUI refresh: read the current MiniShield state into the widget.
gui_set_checked(protection_toggle.value());
~~~

value() reads the current Shield state; set(bool) writes it. Setting false returns UIError::Unauthorized unless runtime disable was explicitly enabled before protect(). If an on_change callback throws after the Shield state changed, set() returns UIError::CallbackFailedAfterCommit; the state change is not rolled back. A state change made elsewhere through Shield::set_protection_enabled() is visible on the next value() read. The host GUI controls when it refreshes/polls; the library does not own a GUI event loop and does not push toolkit-specific events.

Only the protection_enabled property is built in for v0.3.2. Custom settings and controls can use ordinary callbacks to call the host application's own configuration code.

## 5. Read data for dashboards

~~~cpp
const auto stats = ui.statistics();
const auto logging = ui.logging_status();
const bool enabled = ui.protection_enabled();
~~~

The returned StatisticsSnapshot and LoggingStatus are value snapshots. Use them to populate labels, tables, and charts in the GUI. Refresh them on the host application's preferred UI cadence.

## 6. Result handling

Bindings return ms::UIResult:

- UIError::None: operation succeeded.
- UIError::InvalidWidgetId: ID is empty, longer than 128 bytes, or contains a control character.
- UIError::NoHandler: no callback has been registered for the button.
- UIError::NotInitialized: a built-in management action was called before shield.protect().
- UIError::UnboundProperty: a toggle was not bound to a supported property.
- UIError::CallbackFailed: a user callback threw an exception before an associated state commit.
- UIError::CallbackFailedAfterCommit: a toggle state changed, but its callback then threw.
- UIError::Unauthorized: runtime disable has not been explicitly enabled.
- UIError::InvalidAction: the action value is not supported.

Check the result and use message() when presenting an error.

## 7. Framework boundary and security

- UI Bridge is a native C++ API, not an HTTP/REST server, IPC service, web socket, or remote-control endpoint.
- It does not create GUI controls or depend on Qt, ImGui, GTK, Flutter, or another toolkit.
- The host connects native widget events to ButtonBinding::click() and ToggleBinding::set().
- The host refreshes widget state by reading ToggleBinding::value(), UIBridge::statistics(), and UIBridge::logging_status().
- The Shield must outlive all bindings and callback invocations. Stop and join worker threads before destroying the Shield.
- Runtime disable is denied by default. Applications must explicitly call allow_runtime_disable() before protect() to opt in.
- The bridge does not provide user authentication or authorization. Do not expose administrative bindings to untrusted users or remote clients without a host access-control layer.
- Each binding snapshots its handler list before invocation and serializes invocations for that binding. Captured host objects still require their own lifetime and synchronization discipline.
- Built-in disable protection intentionally bypasses request checks. Place it behind a trusted administrative control.

The UI Bridge is additive. Existing Shield, AIP, logging, and request-admission APIs remain available and do not require GUI dependencies.
