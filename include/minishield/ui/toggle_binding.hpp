#pragma once

#include "minishield/shield.hpp"
#include "minishield/ui/types.hpp"

#include <concepts>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

namespace minishield {

class ToggleBinding {
public:
    ToggleBinding(Shield& shield, std::string_view id)
        : shield_(&shield), id_(id), valid_(detail::valid_widget_id(id)) {}

    [[nodiscard]] std::string_view id() const noexcept { return id_; }
    [[nodiscard]] bool valid() const noexcept { return valid_; }
    [[nodiscard]] bool bound() const noexcept { return bound_; }

    ToggleBinding& bind(property::ProtectionEnabled) noexcept {
        bound_ = true;
        return *this;
    }

    template <typename Callback>
        requires std::invocable<std::decay_t<Callback>&, bool>
    ToggleBinding& on_change(Callback&& callback) {
        using Function = std::decay_t<Callback>;
        auto function = std::make_shared<Function>(
            std::forward<Callback>(callback));
        on_change_ = [function](bool value) {
            std::invoke(*function, value);
        };
        return *this;
    }

    // Read current Shield state when refreshing the external widget.
    [[nodiscard]] bool value() const noexcept {
        return valid_ && bound_ && shield_->protection_enabled();
    }

    // Write a GUI state change back to the Shield.
    [[nodiscard]] UIResult set(bool value) const noexcept {
        if (!valid_) return {UIError::InvalidWidgetId};
        if (!bound_) return {UIError::UnboundProperty};
        if (!shield_->set_protection_enabled(value)) {
            return {UIError::NotInitialized};
        }

        try {
            if (on_change_) on_change_(value);
        } catch (...) {
            return {UIError::CallbackFailed};
        }
        return {};
    }

private:
    Shield* shield_;
    std::string id_;
    bool valid_;
    bool bound_ = false;
    std::function<void(bool)> on_change_;
};

} // namespace minishield
