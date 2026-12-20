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
#include <vector>

namespace minishield {

class ButtonBinding {
public:
    ButtonBinding(Shield& shield, std::string_view id)
        : shield_(&shield), id_(id), valid_(detail::valid_widget_id(id)) {}

    [[nodiscard]] std::string_view id() const noexcept { return id_; }
    [[nodiscard]] bool valid() const noexcept { return valid_; }

    ButtonBinding& on_click(UIAction action_value) {
        handlers_.clear();
        return then(action_value);
    }

    template <typename Callback>
        requires std::invocable<std::decay_t<Callback>&>
    ButtonBinding& on_click(Callback&& callback) {
        handlers_.clear();
        return then(std::forward<Callback>(callback));
    }

    ButtonBinding& then(UIAction action_value) {
        switch (action_value) {
            case UIAction::EnableProtection:
                handlers_.emplace_back([shield = shield_]() noexcept {
                    return shield->set_protection_enabled(true)
                        ? UIResult{}
                        : UIResult{UIError::NotInitialized};
                });
                break;
            case UIAction::DisableProtection:
                handlers_.emplace_back([shield = shield_]() noexcept {
                    return shield->set_protection_enabled(false)
                        ? UIResult{}
                        : UIResult{UIError::NotInitialized};
                });
                break;
            case UIAction::FlushLogs:
                handlers_.emplace_back([shield = shield_]() noexcept {
                    shield->flush_logs();
                    return UIResult{};
                });
                break;
            default:
                handlers_.emplace_back([]() noexcept {
                    return UIResult{UIError::InvalidAction};
                });
                break;
        }
        return *this;
    }

    template <typename Callback>
        requires std::invocable<std::decay_t<Callback>&>
    ButtonBinding& then(Callback&& callback) {
        using Function = std::decay_t<Callback>;
        auto function = std::make_shared<Function>(
            std::forward<Callback>(callback));
        handlers_.emplace_back([function]() -> UIResult {
            std::invoke(*function);
            return {};
        });
        return *this;
    }

    [[nodiscard]] UIResult click() const noexcept {
        if (!valid_) return {UIError::InvalidWidgetId};
        if (handlers_.empty()) return {UIError::NoHandler};

        try {
            for (const auto& handler : handlers_) {
                const auto result = handler();
                if (!result) return result;
            }
        } catch (...) {
            return {UIError::CallbackFailed};
        }
        return {};
    }

private:
    using Handler = std::function<UIResult()>;

    Shield* shield_;
    std::string id_;
    bool valid_;
    std::vector<Handler> handlers_;
};

} // namespace minishield
