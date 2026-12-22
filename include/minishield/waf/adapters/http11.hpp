#pragma once
#include "minishield/waf/core/protocol_adapter.hpp"
namespace minishield::waf {
class Http11Adapter {
public:
    [[nodiscard]] static AdaptResult adapt(const HostParsedRequest& request) noexcept {
        return adapt_parsed_request(HttpVersion::Http11, request);
    }
};
} // namespace minishield::waf
