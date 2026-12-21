#pragma once

#include <string_view>

namespace minishield {

enum class UIError {
    None,
    InvalidWidgetId,
    NoHandler,
    NotInitialized,
    UnboundProperty,
    CallbackFailed,
    CallbackFailedAfterCommit,
    Unauthorized,
    InvalidAction
};

struct UIResult {
    UIError error = UIError::None;

    [[nodiscard]] constexpr explicit operator bool() const noexcept {
        return error == UIError::None;
    }

    [[nodiscard]] constexpr bool ok() const noexcept {
        return error == UIError::None;
    }

    [[nodiscard]] constexpr std::string_view message() const noexcept {
        switch (error) {
            case UIError::None: return "success";
            case UIError::InvalidWidgetId: return "widget ID must contain 1-128 non-control bytes";
            case UIError::NoHandler: return "no click handler is registered";
            case UIError::NotInitialized: return "call Shield::protect() before using management actions";
            case UIError::UnboundProperty: return "toggle is not bound to a MiniShield property";
            case UIError::CallbackFailed: return "a user callback threw an exception";
            case UIError::CallbackFailedAfterCommit: return "state was changed, but the callback threw an exception";
            case UIError::Unauthorized: return "runtime protection disable is not authorized";
            case UIError::InvalidAction: return "unknown MiniShield UI action";
        }
        return "unknown UI error";
    }
};

enum class UIAction {
    EnableProtection,
    DisableProtection,
    FlushLogs
};

namespace action {
inline constexpr UIAction enable_protection = UIAction::EnableProtection;
inline constexpr UIAction disable_protection = UIAction::DisableProtection;
inline constexpr UIAction flush_logs = UIAction::FlushLogs;
} // namespace action

namespace property {
struct ProtectionEnabled {};
inline constexpr ProtectionEnabled protection_enabled{};
} // namespace property

namespace detail {

[[nodiscard]] constexpr bool valid_widget_id(std::string_view id) noexcept {
    if (id.empty() || id.size() > 128) return false;
    for (const unsigned char ch : id) {
        if (ch < 0x20U || ch == 0x7FU) return false;
    }
    return true;
}

} // namespace detail
} // namespace minishield
