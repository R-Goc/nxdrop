#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <utility>

namespace nxdrop {

enum class MatchAction : std::uint8_t {
  Allow = 0,
  Block,
  Rewrite,
};

struct MatchResult {
  MatchAction action{MatchAction::Allow};
  std::uint16_t list_idx{0};
  std::uint64_t file_offset{0};
  std::uint16_t flags{0};

  constexpr bool operator==(const MatchResult &) const = default;
};

struct RuleSnapshot {
  std::uint64_t generation{0};
  std::uint32_t rule_count{0};
  MatchResult default_result{};
};

class RuleStore {
public:
  RuleStore() : snapshot_(std::make_shared<const RuleSnapshot>()) {}

  [[nodiscard]] std::shared_ptr<const RuleSnapshot> load() const noexcept {
    return snapshot_.load(std::memory_order_acquire);
  }

  void publish(std::shared_ptr<const RuleSnapshot> next) noexcept {
    snapshot_.store(std::move(next), std::memory_order_release);
  }

private:
  std::atomic<std::shared_ptr<const RuleSnapshot>> snapshot_;
};

} // namespace nxdrop
