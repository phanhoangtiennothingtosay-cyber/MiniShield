#pragma once

#include "minishield/shield.hpp"
#include "minishield/ui/types.hpp"

#include <concepts>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

namespace minishield {

class ToggleBinding {
private:
    struct SharedState {
        mutable std::mutex mutex;
        bool bound = false;
        std::function<void(bool)> on_change;
        std::recursive_mutex callback_mutex;
    };

public:
    ToggleBinding(Shield& shield, std::string_view id)
        : shield_(&shield), id_(id), valid_(detail::valid_widget_id(id)),
          state_(std::make_shared<SharedState>()) {}

    [[nodiscard]] std::string_view id() const noexcept { return id_; }
    [[nodiscard]] bool valid() const noexcept { return valid_; }

    [[nodiscard]] bool bound() const {
        std::lock_guard<std::mutex> lock(state_->mutex);
        return state_->bound;
    }

    ToggleBinding& bind(property::ProtectionEnabled) {
        std::lock_guard<std::mutex> lock(state_->mutex);
        state_->bound = true;
        return *this;
    }

    template <typename Callback>
        requires std::invocable<std::decay_t<Callback>&, bool>
    ToggleBinding& on_change(Callback&& callback) {
        using Function = std::decay_t<Callback>;
        auto function = std::make_shared<Function>(
            std::forward<Callback>(callback));
        std::lock_guard<std::mutex> lock(state_->mutex);
        state_->on_change = [function](bool value) {
            std::invoke(*function, value);
        };
        return *this;
    }

    [[nodiscard]] bool value() const {
        if (!valid_) return false;
        {
            std::lock_guard<std::mutex> lock(state_->mutex);
            if (!state_->bound) return false;
        }
        return shield_->protection_enabled();
    }

    [[nodiscard]] UIResult set(bool value) const noexcept {
        try {
            if (!valid_) return {UIError::InvalidWidgetId};

            std::function<void(bool)> callback;
            {
                std::lock_guard<std::mutex> lock(state_->mutex);
                if (!state_->bound) return {UIError::UnboundProperty};
                callback = state_->on_change;
            }

            if (!shield_->initialized()) return {UIError::NotInitialized};

            std::lock_guard<std::recursive_mutex> callback_lock(state_->callback_mutex);
            if (!shield_->set_protection_enabled(value)) {
                return value ? UIResult{UIError::NotInitialized}
                             : UIResult{UIError::Unauthorized};
            }

            try {
                if (callback) callback(value);
            } catch (...) {
                // The Shield state transition has already committed.
                return {UIError::CallbackFailedAfterCommit};
            }
            return {};
        } catch (...) {
            return {UIError::CallbackFailed};
        }
    }
private:
    Shield* shield_;
    std::string id_;
    bool valid_;
    std::shared_ptr<SharedState> state_;
};

} // namespace minishield
