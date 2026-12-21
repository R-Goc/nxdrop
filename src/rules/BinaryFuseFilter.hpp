// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace nxdrop {

class BinaryFuse8 {
public:
  [[nodiscard]] bool build(std::span<const std::uint64_t> keys);
  [[nodiscard]] bool build(std::span<const std::uint32_t> keys);

  void clear() noexcept {
    seed_ = 0;
    segment_length_ = 0;
    segment_length_mask_ = 0;
    segment_count_ = 0;
    segment_count_length_ = 0;
    array_length_ = 0;
    fingerprints_.clear();
  }

  [[nodiscard]] bool empty() const noexcept { return fingerprints_.empty(); }
  [[nodiscard]] std::size_t size_bytes() const noexcept { return fingerprints_.size(); }
  [[nodiscard]] std::size_t fingerprint_count() const noexcept { return fingerprints_.size(); }

  [[nodiscard]] bool contains(std::uint64_t key) const noexcept {
    if (fingerprints_.empty()) [[unlikely]] {
      return false;
    }
    const std::uint64_t hash = mix64(key + seed_);
    const std::uint8_t f = fingerprint(hash);
    const HashBatch h = hash_batch(hash);
    const std::uint32_t acc = static_cast<std::uint32_t>(fingerprints_[h.h0]) ^
                              static_cast<std::uint32_t>(fingerprints_[h.h1]) ^
                              static_cast<std::uint32_t>(fingerprints_[h.h2]);
    return f == static_cast<std::uint8_t>(acc);
  }

private:
  struct HashBatch {
    std::uint32_t h0;
    std::uint32_t h1;
    std::uint32_t h2;
  };

  static constexpr std::uint64_t mix64(std::uint64_t k) noexcept {
    k ^= k >> 33U;
    k *= 0xFF51AFD7ED558CCDULL;
    k ^= k >> 33U;
    k *= 0xC4CEB9FE1A85EC53ULL;
    k ^= k >> 33U;
    return k;
  }

  static constexpr std::uint8_t fingerprint(std::uint64_t hash) noexcept {
    return static_cast<std::uint8_t>(hash ^ (hash >> 32U));
  }

  static constexpr std::uint64_t mulhi64(std::uint64_t a, std::uint64_t b) noexcept {
#ifdef __SIZEOF_INT128__
    return static_cast<std::uint64_t>((static_cast<unsigned __int128>(a) * static_cast<unsigned __int128>(b)) >> 64U);
#else
    const std::uint64_t a_lo = static_cast<std::uint32_t>(a);
    const std::uint64_t a_hi = a >> 32U;
    const std::uint64_t b_lo = static_cast<std::uint32_t>(b);
    const std::uint64_t b_hi = b >> 32U;

    const std::uint64_t p0 = a_lo * b_lo;
    const std::uint64_t p1 = a_lo * b_hi;
    const std::uint64_t p2 = a_hi * b_lo;
    const std::uint64_t p3 = a_hi * b_hi;

    const std::uint64_t carry = ((p0 >> 32U) + static_cast<std::uint32_t>(p1) + static_cast<std::uint32_t>(p2)) >> 32U;
    return p3 + (p1 >> 32U) + (p2 >> 32U) + carry;
#endif
  }

  [[nodiscard]] HashBatch hash_batch(std::uint64_t hash) const noexcept {
    const auto h0 = static_cast<std::uint32_t>(mulhi64(hash, segment_count_length_));
    std::uint32_t h1 = h0 + segment_length_;
    std::uint32_t h2 = h1 + segment_length_;
    h1 ^= static_cast<std::uint32_t>(hash >> 18U) & segment_length_mask_;
    h2 ^= static_cast<std::uint32_t>(hash) & segment_length_mask_;
    return HashBatch{.h0 = h0, .h1 = h1, .h2 = h2};
  }

  [[nodiscard]] bool peel_once(std::span<const std::uint64_t> unique_keys, std::vector<std::uint32_t> &t2count,
                               std::vector<std::uint64_t> &t2hash, std::vector<std::uint32_t> &alone,
                               std::vector<std::uint64_t> &reverse_order, std::vector<std::uint8_t> &reverse_h) const;

  std::uint64_t seed_{0};
  std::uint32_t segment_length_{0};
  std::uint32_t segment_length_mask_{0};
  std::uint32_t segment_count_{0};
  std::uint32_t segment_count_length_{0};
  std::uint32_t array_length_{0};
  std::vector<std::uint8_t> fingerprints_;
};

} // namespace nxdrop
