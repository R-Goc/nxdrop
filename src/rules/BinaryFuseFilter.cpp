// SPDX-License-Identifier: BSD-3-Clause

#include <rules/BinaryFuseFilter.hpp>

#include <algorithm>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace nxdrop {

namespace {
namespace NXDROP_TU {

constexpr std::uint32_t kMaxSegmentLength = std::uint32_t{1} << 18U;
constexpr std::uint32_t kMaxBuildAttempts = 100;

std::uint32_t calculate_segment_length(std::size_t size) noexcept {
  if (size <= 1) {
    return 4;
  }
  const double raw = std::floor((std::log(static_cast<double>(size)) / std::log(3.33)) + 2.25);
  const auto shift = static_cast<std::uint32_t>(std::clamp(raw, 2.0, 18.0));
  return std::min(kMaxSegmentLength, std::uint32_t{1} << shift);
}

double calculate_size_factor(std::size_t size) noexcept {
  if (size <= 1) {
    return 1.125;
  }
  const double ratio = std::log(1000000.0) / std::log(static_cast<double>(size));
  return std::max(1.125, 0.875 + (0.25 * std::max(1.0, ratio)));
}

std::uint64_t splitmix64(std::uint64_t &state) noexcept {
  state += 0x9E3779B97F4A7C15ULL;
  std::uint64_t z = state;
  z = (z ^ (z >> 30U)) * 0xBF58476D1CE4E5B9ULL;
  z = (z ^ (z >> 27U)) * 0x94D049BB133111EBULL;
  return z ^ (z >> 31U);
}

} // namespace NXDROP_TU
} // namespace

bool BinaryFuse8::build(std::span<const std::uint32_t> keys) {
  std::vector<std::uint64_t> wide;
  wide.reserve(keys.size());
  for (const std::uint32_t k : keys) {
    wide.push_back(static_cast<std::uint64_t>(k));
  }
  return build(std::span<const std::uint64_t>{wide});
}

bool BinaryFuse8::peel_once(std::span<const std::uint64_t> unique_keys, std::vector<std::uint32_t> &t2count,
                            std::vector<std::uint64_t> &t2hash, std::vector<std::uint32_t> &alone,
                            std::vector<std::uint64_t> &reverse_order, std::vector<std::uint8_t> &reverse_h) const {
  std::ranges::fill(t2count, 0U);
  std::ranges::fill(t2hash, 0ULL);

  for (const std::uint64_t key : unique_keys) {
    const std::uint64_t hash = mix64(key + seed_);
    const HashBatch h = hash_batch(hash);
    t2count[h.h0] += 4U;
    t2hash[h.h0] ^= hash;
    t2count[h.h1] += 4U;
    t2count[h.h1] ^= 1U;
    t2hash[h.h1] ^= hash;
    t2count[h.h2] += 4U;
    t2count[h.h2] ^= 2U;
    t2hash[h.h2] ^= hash;
  }

  std::size_t alone_size = 0;
  for (std::uint32_t i = 0; i < array_length_; ++i) {
    if ((t2count[i] >> 2U) == 1U) {
      alone[alone_size++] = i;
    }
  }

  const auto detach = [&](std::uint32_t slot, std::uint32_t tag, std::uint64_t hash) {
    t2count[slot] -= 4U;
    t2count[slot] ^= tag;
    t2hash[slot] ^= hash;
    if ((t2count[slot] >> 2U) == 1U) {
      alone[alone_size++] = slot;
    }
  };

  std::size_t stack_size = 0;
  while (alone_size > 0) {
    const std::uint32_t idx = alone[--alone_size];
    if ((t2count[idx] >> 2U) != 1U) {
      continue;
    }
    const std::uint64_t hash = t2hash[idx];
    const auto found = static_cast<std::uint8_t>(t2count[idx] & 3U);
    reverse_order[stack_size] = hash;
    reverse_h[stack_size] = found;
    ++stack_size;

    const HashBatch h = hash_batch(hash);
    if (found != 0U) {
      detach(h.h0, 0U, hash);
    }
    if (found != 1U) {
      detach(h.h1, 1U, hash);
    }
    if (found != 2U) {
      detach(h.h2, 2U, hash);
    }
  }

  return stack_size == unique_keys.size();
}

bool BinaryFuse8::build(std::span<const std::uint64_t> keys) {
  clear();
  if (keys.empty()) {
    return true;
  }

  std::vector<std::uint64_t> unique_keys(keys.begin(), keys.end());
  std::ranges::sort(unique_keys);
  const auto dup = std::ranges::unique(unique_keys);
  unique_keys.erase(dup.begin(), dup.end());

  const std::size_t size = unique_keys.size();
  segment_length_ = NXDROP_TU::calculate_segment_length(size);
  segment_length_mask_ = segment_length_ - 1U;

  const double size_factor = NXDROP_TU::calculate_size_factor(size);
  const auto capacity = static_cast<std::uint32_t>(std::llround(static_cast<double>(size) * size_factor));

  const std::uint32_t init_segments = (capacity + segment_length_ - 1U) / segment_length_;
  const std::uint32_t init_segment_count = (init_segments <= 2U) ? 1U : (init_segments - 2U);
  array_length_ = (init_segment_count + 2U) * segment_length_;

  const std::uint32_t total_segments = (array_length_ + segment_length_ - 1U) / segment_length_;
  segment_count_ = (total_segments <= 2U) ? 1U : (total_segments - 2U);
  array_length_ = (segment_count_ + 2U) * segment_length_;
  segment_count_length_ = segment_count_ * segment_length_;

  std::vector<std::uint32_t> t2count(array_length_, 0);
  std::vector<std::uint64_t> t2hash(array_length_, 0);
  std::vector<std::uint32_t> alone(array_length_, 0);
  std::vector<std::uint64_t> reverse_order(size, 0);
  std::vector<std::uint8_t> reverse_h(size, 0);

  std::uint64_t rng_state = 0x726B2B9D438B9D4DULL;
  bool peeled = false;

  for (std::uint32_t attempt = 0; attempt < NXDROP_TU::kMaxBuildAttempts; ++attempt) {
    seed_ = NXDROP_TU::splitmix64(rng_state);
    if (peel_once(unique_keys, t2count, t2hash, alone, reverse_order, reverse_h)) {
      peeled = true;
      break;
    }
  }

  if (!peeled) {
    clear();
    return false;
  }

  fingerprints_.assign(array_length_, 0U);
  for (std::size_t i = size; i > 0; --i) {
    const std::uint64_t hash = reverse_order[i - 1];
    const std::uint8_t found = reverse_h[i - 1];
    const HashBatch h = hash_batch(hash);
    const std::uint32_t f = fingerprint(hash);
    if (found == 0U) {
      const std::uint32_t val =
          f ^ static_cast<std::uint32_t>(fingerprints_[h.h1]) ^ static_cast<std::uint32_t>(fingerprints_[h.h2]);
      fingerprints_[h.h0] = static_cast<std::uint8_t>(val);
    } else if (found == 1U) {
      const std::uint32_t val =
          f ^ static_cast<std::uint32_t>(fingerprints_[h.h0]) ^ static_cast<std::uint32_t>(fingerprints_[h.h2]);
      fingerprints_[h.h1] = static_cast<std::uint8_t>(val);
    } else {
      const std::uint32_t val =
          f ^ static_cast<std::uint32_t>(fingerprints_[h.h0]) ^ static_cast<std::uint32_t>(fingerprints_[h.h1]);
      fingerprints_[h.h2] = static_cast<std::uint8_t>(val);
    }
  }

  return true;
}

} // namespace nxdrop
