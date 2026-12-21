#pragma once

#include "minishield/shield.hpp"
#include "minishield/ui/button_binding.hpp"
#include "minishield/ui/toggle_binding.hpp"

#include <string_view>

namespace minishield {

// Framework-neutral, in-process bridge for GUI libraries owned by the host app.
// The host creates widgets and connects their native events to these bindings.
class UIBridge {
public:
    explicit UIBridge(Shield& shield) noexcept : shield_(&shield) {}

    [[nodiscard]] ButtonBinding button(std::string_view id) const {
        return ButtonBinding(*shield_, id);
    }

    [[nodiscard]] ToggleBinding toggle(std::string_view id) const {
        return ToggleBinding(*shield_, id);
    }

    [[nodiscard]] bool protection_enabled() const noexcept {
        return shield_->protection_enabled();
    }

    [[nodiscard]] UIResult set_protection_enabled(bool enabled) const noexcept {
        if (!shield_->initialized()) return {UIError::NotInitialized};
        if (shield_->set_protection_enabled(enabled)) return {};
        return enabled ? UIResult{UIError::NotInitialized}
                       : UIResult{UIError::Unauthorized};
    }

    [[nodiscard]] StatisticsSnapshot statistics() const noexcept {
        return shield_->statistics();
    }

    [[nodiscard]] LoggingStatus logging_status() const noexcept {
        return shield_->logging_status();
    }

    void flush_logs() const {
        shield_->flush_logs();
    }

private:
    Shield* shield_;
};

} // namespace minishield
