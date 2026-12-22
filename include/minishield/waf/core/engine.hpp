#pragma once
#include "minishield/waf/core/types.hpp"
#include <string_view>

namespace minishield::waf {
class IWafEngine {
public:
    virtual ~IWafEngine() = default;
    [[nodiscard]] virtual std::string_view name() const noexcept = 0;
    [[nodiscard]] virtual bool initialize() = 0;
    virtual void shutdown() noexcept = 0;
    // May throw; WafFirewall translates exceptions to Action::Error.
    // Returned Decision::module_id must refer to storage that outlives the
    // Decision object (normally a string literal or an engine-owned string).
    [[nodiscard]] virtual Decision inspect(const RequestView& request) const = 0;
};
} // namespace minishield::waf
