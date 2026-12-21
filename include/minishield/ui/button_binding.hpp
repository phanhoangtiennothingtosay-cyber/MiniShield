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
#include <vector>

namespace minishield {

class ButtonBinding {
private:
    using Handler = std::function<UIResult()>;
    struct SharedState {
        mutable std::mutex mutex;
        std::vector<Handler> handlers;
        std::recursive_mutex invoke_mutex;
    };

public:
    ButtonBinding(Shield& shield, std::string_view id)
        : shield_(&shield), id_(id), valid_(detail::valid_widget_id(id)),
          state_(std::make_shared<SharedState>()) {}

    [[nodiscard]] std::string_view id() const noexcept { return id_; }
    [[nodiscard]] bool valid() const noexcept { return valid_; }

    ButtonBinding& on_click(UIAction action_value) {
        std::lock_guard<std::mutex> lock(state_->mutex);
        state_->handlers.clear();
        append_action_locked(action_value);
        return *this;
    }

    template <typename Callback>
        requires std::invocable<std::decay_t<Callback>&>
    ButtonBinding& on_click(Callback&& callback) {
        using Function = std::decay_t<Callback>;
        auto function = std::make_shared<Function>(
            std::forward<Callback>(callback));
        std::lock_guard<std::mutex> lock(state_->mutex);
        state_->handlers.clear();
        state_->handlers.emplace_back([function]() -> UIResult {
            std::invoke(*function);
            return {};
        });
        return *this;
    }

    ButtonBinding& then(UIAction action_value) {
        std::lock_guard<std::mutex> lock(state_->mutex);
        append_action_locked(action_value);
        return *this;
    }

    template <typename Callback>
        requires std::invocable<std::decay_t<Callback>&>
    ButtonBinding& then(Callback&& callback) {
        using Function = std::decay_t<Callback>;
        auto function = std::make_shared<Function>(
            std::forward<Callback>(callback));
        std::lock_guard<std::mutex> lock(state_->mutex);
        state_->handlers.emplace_back([function]() -> UIResult {
            std::invoke(*function);
            return {};
        });
        return *this;
    }

    [[nodiscard]] UIResult click() const noexcept {
        if (!valid_) return {UIError::InvalidWidgetId};

        std::vector<Handler> snapshot;
        try {
            {
                std::lock_guard<std::mutex> lock(state_->mutex);
                snapshot = state_->handlers;
            }
            if (snapshot.empty()) return {UIError::NoHandler};

            // Serialize invocations of the same callback object. Recursive
            // locking allows a callback to dispatch this binding again.
            std::lock_guard<std::recursive_mutex> invoke_lock(state_->invoke_mutex);
            // Invoke a stable snapshot without holding the state lock.
            for (const auto& handler : snapshot) {
                const auto result = handler();
                if (!result) return result;
            }
        } catch (...) {
            return {UIError::CallbackFailed};
        }
        return {};
    }

private:
    void append_action_locked(UIAction action_value) {
        switch (action_value) {
            case UIAction::EnableProtection:
                state_->handlers.emplace_back([shield = shield_]() noexcept {
                    if (!shield->initialized()) return UIResult{UIError::NotInitialized};
                    return shield->set_protection_enabled(true)
                        ? UIResult{}
                        : UIResult{UIError::NotInitialized};
                });
                break;
            case UIAction::DisableProtection:
                state_->handlers.emplace_back([shield = shield_]() noexcept {
                    if (!shield->initialized()) return UIResult{UIError::NotInitialized};
                    return shield->set_protection_enabled(false)
                        ? UIResult{}
                        : UIResult{UIError::Unauthorized};
                });
                break;
            case UIAction::FlushLogs:
                state_->handlers.emplace_back([shield = shield_]() {
                    shield->flush_logs();
                    return UIResult{};
                });
                break;
            default:
                state_->handlers.emplace_back([]() noexcept {
                    return UIResult{UIError::InvalidAction};
                });
                break;
        }
    }

    Shield* shield_;
    std::string id_;
    bool valid_;
    std::shared_ptr<SharedState> state_;
};

} // namespace minishield
