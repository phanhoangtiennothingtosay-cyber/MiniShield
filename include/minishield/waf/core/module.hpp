#pragma once
#include "minishield/waf/core/types.hpp"
#include <string_view>

namespace minishield::waf {
// Module IDs must be stable, non-empty identifiers whose storage outlives the
// module. inspect() may throw; required-module failures are fail-closed.
class IModule {
public:
    virtual ~IModule() = default;
    [[nodiscard]] virtual std::string_view id() const noexcept = 0;
    [[nodiscard]] virtual bool required() const noexcept { return true; }
    [[nodiscard]] virtual ModuleResult inspect(
        const RequestView& request, const InspectionContext& context) const = 0;
};
} // namespace minishield::waf
