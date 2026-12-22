#pragma once
#include "minishield/waf/core/module.hpp"
#include <algorithm>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

namespace minishield::waf {
// Configuration-time registry. Seal before starting workers; afterward the
// module set is immutable for concurrent inspection.
class ModuleRegistry {
public:
    [[nodiscard]] bool add(std::shared_ptr<const IModule> module) {
        if (sealed_ || !module || module->id().empty()) return false;
        for (const auto& current : modules_) {
            if (current->id() == module->id()) return false;
        }
        modules_.push_back(std::move(module));
        sort_modules();
        return true;
    }

    [[nodiscard]] bool replace(
        std::string_view old_id, std::shared_ptr<const IModule> replacement) {
        if (sealed_ || !replacement || replacement->id().empty()) return false;
        std::size_t target = modules_.size();
        for (std::size_t i = 0; i < modules_.size(); ++i) {
            if (modules_[i]->id() == old_id) target = i;
            else if (modules_[i]->id() == replacement->id()) return false;
        }
        if (target == modules_.size()) return false;
        modules_[target] = std::move(replacement);
        sort_modules();
        return true;
    }

    void seal() noexcept { sealed_ = true; }
    [[nodiscard]] bool sealed() const noexcept { return sealed_; }
    [[nodiscard]] std::span<const std::shared_ptr<const IModule>>
    modules() const noexcept { return modules_; }

private:
    void sort_modules() {
        std::sort(modules_.begin(), modules_.end(),
            [](const auto& a, const auto& b) { return a->id() < b->id(); });
    }
    std::vector<std::shared_ptr<const IModule>> modules_;
    bool sealed_ = false;
};
} // namespace minishield::waf
