#pragma once

namespace minishield {

// Implement this interface in the host application only when it controls the
// Agent's complete access path (for example, a tool broker or gateway).
// enforce_decoy_only() must block the original target and permit only the
// isolated decoy. Returning true is a claim that this policy is already active.
// block_session() must fail closed; it must not restore access to the real target.
class AIPAccessController {
public:
    virtual ~AIPAccessController() = default;

    [[nodiscard]] virtual bool enforce_decoy_only() noexcept = 0;
    virtual void block_session() noexcept = 0;
};

} // namespace minishield
