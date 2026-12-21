// SPDX-License-Identifier: BSD-3-Clause

#include <algorithm>
#include <array>
#include <barrier>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <optional>
#include <print>
#include <rules/BinaryFuseFilter.hpp>
#include <rules/RuleEngine.hpp>
#include <rules/RuleParser.hpp>
#include <span>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/resource.h>
#include <thread>
#include <unordered_set>
#include <vector>

namespace {

using Clock = std::chrono::steady_clock;

volatile std::uint64_t g_bench_sink = 0;

void do_not_optimize(std::uint64_t v) noexcept { g_bench_sink = g_bench_sink ^ v; }

struct SplitMix64 {
  std::uint64_t state;

  explicit constexpr SplitMix64(std::uint64_t seed) noexcept : state(seed) {}

  std::uint64_t next() noexcept {
    state += 0x9E3779B97F4A7C15ULL;
    std::uint64_t z = state;
    z = (z ^ (z >> 30U)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27U)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31U);
  }
};

constexpr std::uint32_t mix32(std::uint32_t x) noexcept {
  x ^= x >> 16U;
  x *= 0x7FEB352DU;
  x ^= x >> 15U;
  x *= 0x846CA68BU;
  x ^= x >> 16U;
  return x;
}

constexpr std::uint64_t mix64(std::uint64_t k) noexcept {
  k ^= k >> 33U;
  k *= 0xFF51AFD7ED558CCDULL;
  k ^= k >> 33U;
  k *= 0xC4CEB9FE1A85EC53ULL;
  k ^= k >> 33U;
  return k;
}

constexpr std::size_t next_pow2(std::size_t n) noexcept {
  std::size_t cap = 16;
  while (cap < n) {
    cap <<= 1U;
  }
  return cap;
}

constexpr char to_lower_ascii(char c) noexcept {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

constexpr bool is_shortcut_char(char c) noexcept {
  return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_';
}

struct BenchStats {
  double median{0.0};
  double min_val{0.0};
  double max_val{0.0};
};

BenchStats summarize(std::vector<double> samples) {
  if (samples.empty()) {
    return {};
  }
  std::ranges::sort(samples);
  return BenchStats{
      .median = samples[samples.size() / 2],
      .min_val = samples.front(),
      .max_val = samples.back(),
  };
}

class ReferenceBloom {
public:
  void build(std::span<const std::uint32_t> keys) {
    bits_.clear();
    bit_mask_ = 0;
    if (keys.empty()) {
      return;
    }
    const std::size_t num_bits = std::max<std::size_t>(256, next_pow2(keys.size() * 16));
    bits_.assign(num_bits / 64U, 0ULL);
    bit_mask_ = static_cast<std::uint64_t>(num_bits - 1);
    for (const std::uint32_t key : keys) {
      const std::uint32_t h1 = mix32(key);
      const std::uint32_t h2 = mix32(key ^ 0x9E3779B9U);
      const std::uint64_t b1 = static_cast<std::uint64_t>(h1) & bit_mask_;
      const std::uint64_t b2 = static_cast<std::uint64_t>(h2) & bit_mask_;
      bits_[b1 >> 6U] |= (1ULL << (b1 & 63U));
      bits_[b2 >> 6U] |= (1ULL << (b2 & 63U));
    }
  }

  [[nodiscard]] bool might_contain(std::uint32_t key) const noexcept {
    if (bits_.empty()) {
      return false;
    }
    const std::uint32_t h1 = mix32(key);
    const std::uint32_t h2 = mix32(key ^ 0x9E3779B9U);
    const std::uint64_t b1 = static_cast<std::uint64_t>(h1) & bit_mask_;
    const std::uint64_t b2 = static_cast<std::uint64_t>(h2) & bit_mask_;
    return ((bits_[b1 >> 6U] >> (b1 & 63U)) & 1ULL) != 0ULL && ((bits_[b2 >> 6U] >> (b2 & 63U)) & 1ULL) != 0ULL;
  }

  [[nodiscard]] std::size_t size_bytes() const noexcept { return bits_.size() * sizeof(std::uint64_t); }

private:
  std::vector<std::uint64_t> bits_;
  std::uint64_t bit_mask_{0};
};

std::uint64_t pack_bytes(const char *p, std::size_t width) noexcept {
  std::uint64_t v = 0;
  for (std::size_t i = 0; i < width; ++i) {
    v = (v << 8U) | static_cast<std::uint8_t>(p[i]);
  }
  return v;
}

std::optional<std::uint64_t> extract_shortcut_n(std::string_view pattern, std::size_t width) noexcept {
  std::size_t best_start = 0;
  std::size_t best_len = 0;
  std::size_t cur_start = 0;
  std::size_t cur_len = 0;

  for (std::size_t i = 0; i < pattern.size(); ++i) {
    const char c = to_lower_ascii(pattern[i]);
    if (c == '*' || c == '|' || c == '^') {
      cur_len = 0;
      continue;
    }
    if (is_shortcut_char(c)) {
      if (cur_len == 0) {
        cur_start = i;
      }
      ++cur_len;
      if (cur_len > best_len) {
        best_len = cur_len;
        best_start = cur_start;
      }
    } else {
      cur_len = 0;
    }
  }

  if (best_len < width) {
    return std::nullopt;
  }
  std::array<char, 8> buf{};
  for (std::size_t i = 0; i < width; ++i) {
    buf[i] = to_lower_ascii(pattern[best_start + i]);
  }
  return pack_bytes(buf.data(), width);
}

struct GenericShortcutIndex {
  struct Bucket {
    std::uint64_t key{0};
    std::uint32_t count{0};
  };

  nxdrop::BinaryFuse8 prefilter;
  std::vector<Bucket> buckets;
  std::uint64_t mask{0};
  std::size_t width{4};
  std::size_t indexed_rules{0};
  std::size_t fallback_rules{0};
  std::size_t unique_keys{0};

  void build(std::span<const std::string> patterns, std::size_t w) {
    width = w;
    indexed_rules = 0;
    fallback_rules = 0;
    std::vector<std::uint64_t> keys;
    keys.reserve(patterns.size());

    for (const std::string &pat : patterns) {
      if (const auto k = extract_shortcut_n(pat, w); k.has_value()) {
        keys.push_back(*k);
        ++indexed_rules;
      } else {
        ++fallback_rules;
      }
    }

    std::ranges::sort(keys);
    std::vector<std::uint64_t> uniq;
    uniq.reserve(keys.size());
    for (std::size_t i = 0; i < keys.size(); ++i) {
      if (i == 0 || keys[i] != keys[i - 1]) {
        uniq.push_back(keys[i]);
      }
    }
    unique_keys = uniq.size();
    (void)prefilter.build(std::span<const std::uint64_t>{uniq});

    const std::size_t cap = next_pow2(std::max<std::size_t>(1, uniq.size() * 2));
    buckets.assign(cap, Bucket{});
    mask = static_cast<std::uint64_t>(cap - 1);

    std::size_t i = 0;
    while (i < keys.size()) {
      const std::uint64_t key = keys[i];
      const std::size_t start = i;
      while (i < keys.size() && keys[i] == key) {
        ++i;
      }
      auto slot = static_cast<std::size_t>(mix64(key) & mask);
      while (buckets[slot].count != 0) {
        slot = (slot + 1) & static_cast<std::size_t>(mask);
      }
      buckets[slot] = Bucket{.key = key, .count = static_cast<std::uint32_t>(i - start)};
    }
  }

  [[nodiscard]] std::uint64_t count_candidates(std::string_view qname) const noexcept {
    if (qname.size() < width || buckets.empty()) {
      return 0;
    }
    std::uint64_t total = 0;
    for (std::size_t i = 0; i + width <= qname.size(); ++i) {
      const std::uint64_t key = pack_bytes(qname.data() + i, width);
      if (!prefilter.contains(key)) {
        continue;
      }
      auto slot = static_cast<std::size_t>(mix64(key) & mask);
      while (true) {
        const Bucket &b = buckets[slot];
        if (b.count == 0) {
          break;
        }
        if (b.key == key) {
          total += b.count;
          break;
        }
        slot = (slot + 1) & static_cast<std::size_t>(mask);
      }
    }
    return total;
  }
};

struct Dataset {
  std::string raw_list;
  std::vector<std::string> blocked_sample_domains;
  std::vector<std::string> wildcard_patterns;
  std::vector<std::string> wildcard_sample_queries;
  std::vector<std::string> benign_queries;
};

double current_rss_mib() {
  std::ifstream st("/proc/self/status");
  std::string line;
  while (std::getline(st, line)) {
    if (line.starts_with("VmRSS:")) {
      std::istringstream iss(line.substr(6));
      std::uint64_t kib = 0;
      if (iss >> kib) {
        return static_cast<double>(kib) / 1024.0;
      }
    }
  }
  rusage ru{};
  if (::getrusage(RUSAGE_SELF, &ru) == 0) {
    return static_cast<double>(ru.ru_maxrss) / 1024.0;
  }
  return 0.0;
}

double peak_rss_mib() {
  std::ifstream st("/proc/self/status");
  std::string line;
  while (std::getline(st, line)) {
    if (line.starts_with("VmHWM:")) {
      std::istringstream iss(line.substr(6));
      std::uint64_t kib = 0;
      if (iss >> kib) {
        return static_cast<double>(kib) / 1024.0;
      }
    }
  }
  rusage ru{};
  if (::getrusage(RUSAGE_SELF, &ru) == 0) {
    return static_cast<double>(ru.ru_maxrss) / 1024.0;
  }
  return 0.0;
}

std::vector<std::string> build_mixed_workload(const Dataset &ds, std::size_t total_queries, std::size_t block_pct) {
  std::vector<std::string> mixed;
  if (total_queries == 0 || ds.benign_queries.empty()) {
    return mixed;
  }
  const std::size_t clamped_pct = std::min<std::size_t>(block_pct, 100);
  const std::size_t target_blocked = (total_queries * clamped_pct) / 100U;
  const std::size_t target_benign = total_queries - target_blocked;

  mixed.reserve(total_queries);
  SplitMix64 rng(0x20B10C5EDCAFEULL);

  for (std::size_t i = 0; i < target_benign; ++i) {
    mixed.push_back(ds.benign_queries[i % ds.benign_queries.size()]);
  }

  const bool has_dom = !ds.blocked_sample_domains.empty();
  const bool has_wc = !ds.wildcard_sample_queries.empty();
  for (std::size_t i = 0; i < target_blocked; ++i) {
    if (has_dom && (!has_wc || (i % 10U) != 0U)) {
      mixed.push_back(ds.blocked_sample_domains[rng.next() % ds.blocked_sample_domains.size()]);
    } else if (has_wc) {
      mixed.push_back(ds.wildcard_sample_queries[rng.next() % ds.wildcard_sample_queries.size()]);
    } else {
      mixed.push_back(ds.benign_queries[i % ds.benign_queries.size()]);
    }
  }

  for (std::size_t i = mixed.size(); i > 1; --i) {
    const std::size_t j = rng.next() % i;
    std::swap(mixed[i - 1], mixed[j]);
  }
  return mixed;
}

constexpr std::array<std::string_view, 16> kWords = {
    "ads",   "track",  "metric", "pixel",   "beacon", "click",  "promo",  "stat",
    "cloud", "static", "cdn",    "gateway", "api",    "stream", "events", "telemetry",
};

constexpr std::array<std::string_view, 12> kTlds = {
    "com", "net", "org", "io", "xyz", "top", "info", "ru", "cn", "co.uk", "app", "dev",
};

constexpr std::array<std::string_view, 10> kBenignRoots = {
    "wikipedia.org", "kernel.org", "debian.org",  "mozilla.org",   "github.com",
    "ietf.org",      "w3.org",     "openwrt.org", "archlinux.org", "llvm.org",
};

std::string make_token(SplitMix64 &rng, std::size_t len) {
  static constexpr std::string_view kAlpha = "abcdefghijklmnopqrstuvwxyz0123456789";
  std::string out;
  out.reserve(len);
  for (std::size_t i = 0; i < len; ++i) {
    out.push_back(kAlpha[rng.next() % kAlpha.size()]);
  }
  return out;
}

Dataset generate_synthetic_dataset(std::size_t num_domains, std::size_t num_wildcards, std::size_t num_queries) {
  Dataset ds;
  SplitMix64 rng(0xD29FA50CAFEBEEFULL);

  ds.raw_list.reserve((num_domains * 28) + (num_wildcards * 36));
  ds.blocked_sample_domains.reserve(std::min<std::size_t>(num_domains, 50000));
  ds.wildcard_patterns.reserve(num_wildcards);
  ds.wildcard_sample_queries.reserve(num_wildcards);

  for (std::size_t i = 0; i < num_domains; ++i) {
    const std::string_view w1 = kWords[rng.next() % kWords.size()];
    const std::string_view w2 = kWords[rng.next() % kWords.size()];
    const std::string_view tld = kTlds[rng.next() % kTlds.size()];
    std::string dom;
    if ((i & 3U) == 0U) {
      dom = std::string(w1) + "-" + std::to_string(i) + "." + std::string(w2) + "." + std::string(tld);
    } else {
      dom = std::string(w1) + std::to_string(i) + "-" + make_token(rng, 4) + "." + std::string(tld);
    }

    ds.raw_list.append("||");
    ds.raw_list.append(dom);
    ds.raw_list.append("^\n");

    if (ds.blocked_sample_domains.size() < 50000) {
      if ((i & 1U) == 0U) {
        ds.blocked_sample_domains.push_back("sub." + dom);
      } else {
        ds.blocked_sample_domains.push_back(dom);
      }
    }
  }

  for (std::size_t i = 0; i < num_wildcards; ++i) {
    const std::string_view tld = kTlds[rng.next() % kTlds.size()];
    const std::string tok = make_token(rng, 6 + (i % 5));
    std::string pat;
    std::string sample_q;
    if ((i % 3U) == 0U) {
      pat = "||" + tok + "-*.track." + std::string(tld) + "^";
      sample_q = tok + "-42.track." + std::string(tld);
    } else if ((i % 3U) == 1U) {
      pat = "||*." + tok + "-cdn.*";
      sample_q = "edge." + tok + "-cdn.example.net";
    } else {
      pat = "||ad-" + tok + "*.metrics." + std::string(tld) + "^";
      sample_q = "ad-" + tok + "99.metrics." + std::string(tld);
    }
    ds.raw_list.append(pat);
    ds.raw_list.push_back('\n');
    ds.wildcard_patterns.push_back(std::move(pat));
    ds.wildcard_sample_queries.push_back(std::move(sample_q));
  }

  ds.benign_queries.reserve(num_queries);
  for (std::size_t i = 0; i < num_queries; ++i) {
    const std::string_view root = kBenignRoots[rng.next() % kBenignRoots.size()];
    ds.benign_queries.push_back("host-" + std::to_string(i) + "." + make_token(rng, 5) + "." + std::string(root));
  }

  return ds;
}

std::optional<Dataset> load_list_file(const std::string &path, std::size_t num_queries) {
  const std::ifstream in(path, std::ios::binary);
  if (!in) {
    return std::nullopt;
  }
  std::ostringstream ss;
  ss << in.rdbuf();

  Dataset ds;
  ds.raw_list = ss.str();

  nxdrop::parse_rule_list_streaming(
      ds.raw_list, 0,
      [](void *ctx, const nxdrop::RuleView &r) {
        auto *out = static_cast<Dataset *>(ctx);
        if ((r.kind == nxdrop::RuleKind::ExactDomain || r.kind == nxdrop::RuleKind::PureDomain) &&
            (r.flags & nxdrop::kRuleFlagException) == 0U && out->blocked_sample_domains.size() < 50000) {
          out->blocked_sample_domains.emplace_back(r.pattern);
        } else if (r.kind == nxdrop::RuleKind::Pattern) {
          out->wildcard_patterns.emplace_back(r.pattern);
        }
      },
      &ds);

  SplitMix64 rng(0xA11CE5EED1234567ULL);
  ds.benign_queries.reserve(num_queries);
  for (std::size_t i = 0; i < num_queries; ++i) {
    const std::string_view root = kBenignRoots[rng.next() % kBenignRoots.size()];
    ds.benign_queries.push_back("clean-" + std::to_string(i) + "." + make_token(rng, 5) + "." + std::string(root));
  }
  return ds;
}

void bench_prefilter(std::span<const std::string> wildcard_patterns, std::size_t num_runs) {
  std::vector<std::uint32_t> pos_keys;
  pos_keys.reserve(wildcard_patterns.size());
  for (const std::string &pat : wildcard_patterns) {
    if (const auto k = extract_shortcut_n(pat, 4); k.has_value()) {
      pos_keys.push_back(static_cast<std::uint32_t>(*k));
    }
  }
  if (pos_keys.size() < 1000) {
    SplitMix64 rng(0xF00DBABE1234ULL);
    while (pos_keys.size() < 10000) {
      pos_keys.push_back(static_cast<std::uint32_t>(rng.next()));
    }
  }

  std::ranges::sort(pos_keys);
  const auto dup = std::ranges::unique(pos_keys);
  pos_keys.erase(dup.begin(), dup.end());

  const std::unordered_set<std::uint32_t> pos_set(pos_keys.begin(), pos_keys.end());
  std::vector<std::uint32_t> neg_keys;
  neg_keys.reserve(200000);
  SplitMix64 rng(0xBADF00D56789ULL);
  while (neg_keys.size() < 200000) {
    const auto k = static_cast<std::uint32_t>(rng.next());
    if (!pos_set.contains(k)) {
      neg_keys.push_back(k);
    }
  }

  nxdrop::BinaryFuse8 fuse;
  const bool fuse_ok = fuse.build(std::span<const std::uint32_t>{pos_keys});

  ReferenceBloom bloom;
  bloom.build(std::span<const std::uint32_t>{pos_keys});

  std::size_t fuse_fn = 0;
  std::size_t bloom_fn = 0;
  for (const std::uint32_t k : pos_keys) {
    if (!fuse.contains(k)) {
      ++fuse_fn;
    }
    if (!bloom.might_contain(k)) {
      ++bloom_fn;
    }
  }

  std::size_t fuse_fp = 0;
  std::size_t bloom_fp = 0;
  for (const std::uint32_t k : neg_keys) {
    if (fuse.contains(k)) {
      ++fuse_fp;
    }
    if (bloom.might_contain(k)) {
      ++bloom_fp;
    }
  }

  std::vector<double> fuse_ns_samples;
  std::vector<double> bloom_ns_samples;
  fuse_ns_samples.reserve(num_runs);
  bloom_ns_samples.reserve(num_runs);

  constexpr std::size_t kRepeats = 10;
  const std::size_t total_ops = neg_keys.size() * kRepeats;

  for (std::size_t run = 0; run < num_runs; ++run) {
    {
      std::uint64_t hits = 0;
      const auto t0 = Clock::now();
      for (std::size_t rep = 0; rep < kRepeats; ++rep) {
        for (const std::uint32_t k : neg_keys) {
          hits += fuse.contains(k) ? 1ULL : 0ULL;
        }
      }
      const auto dt = std::chrono::duration<double, std::nano>(Clock::now() - t0).count();
      do_not_optimize(hits);
      fuse_ns_samples.push_back(dt / static_cast<double>(total_ops));
    }
    {
      std::uint64_t hits = 0;
      const auto t0 = Clock::now();
      for (std::size_t rep = 0; rep < kRepeats; ++rep) {
        for (const std::uint32_t k : neg_keys) {
          hits += bloom.might_contain(k) ? 1ULL : 0ULL;
        }
      }
      const auto dt = std::chrono::duration<double, std::nano>(Clock::now() - t0).count();
      do_not_optimize(hits);
      bloom_ns_samples.push_back(dt / static_cast<double>(total_ops));
    }
  }

  const BenchStats fuse_stats = summarize(std::move(fuse_ns_samples));
  const BenchStats bloom_stats = summarize(std::move(bloom_ns_samples));
  const double fuse_fpr = (100.0 * static_cast<double>(fuse_fp)) / static_cast<double>(neg_keys.size());
  const double bloom_fpr = (100.0 * static_cast<double>(bloom_fp)) / static_cast<double>(neg_keys.size());
  const double fuse_bpk = (8.0 * static_cast<double>(fuse.size_bytes())) / static_cast<double>(pos_keys.size());
  const double bloom_bpk = (8.0 * static_cast<double>(bloom.size_bytes())) / static_cast<double>(pos_keys.size());

  std::println("\n=== Prefilter: BinaryFuse8 vs Bloom ({} unique keys, {} neg probes, {} runs) ===", pos_keys.size(),
               neg_keys.size(), num_runs);
  std::println("  BinaryFuse8: built={}, bytes={} ({:.2f} bits/key), FN={}, FPR={:.4f}%, lookup={:.2f} ns/op "
               "(range {:.2f}..{:.2f})",
               fuse_ok, fuse.size_bytes(), fuse_bpk, fuse_fn, fuse_fpr, fuse_stats.median, fuse_stats.min_val,
               fuse_stats.max_val);
  std::println("  Bloom:       bytes={} ({:.2f} bits/key), FN={}, FPR={:.4f}%, lookup={:.2f} ns/op "
               "(range {:.2f}..{:.2f})",
               bloom.size_bytes(), bloom_bpk, bloom_fn, bloom_fpr, bloom_stats.median, bloom_stats.min_val,
               bloom_stats.max_val);
}

void bench_shortcut_widths(std::span<const std::string> wildcard_patterns, std::span<const std::string> benign_queries,
                           std::size_t num_runs) {
  std::println("\n=== Shortcut Width: 4 vs 5 vs 6 vs 8 bytes ({} wildcard rules, {} benign queries, {} runs) ===",
               wildcard_patterns.size(), benign_queries.size(), num_runs);
  if (wildcard_patterns.empty()) {
    std::println("  (no wildcard rules in dataset)");
    return;
  }

  constexpr std::array<std::size_t, 4> kWidths = {4, 5, 6, 8};
  std::array<GenericShortcutIndex, 4> indices;
  for (std::size_t wi = 0; wi < kWidths.size(); ++wi) {
    indices[wi].build(wildcard_patterns, kWidths[wi]);
  }

  std::array<std::vector<double>, 4> ns_samples;
  std::array<std::uint64_t, 4> candidate_counts{};
  for (std::size_t run = 0; run < num_runs; ++run) {
    for (std::size_t wi = 0; wi < kWidths.size(); ++wi) {
      std::uint64_t cands = 0;
      const auto t0 = Clock::now();
      for (const std::string &q : benign_queries) {
        cands += indices[wi].count_candidates(q);
      }
      const auto dt = std::chrono::duration<double, std::nano>(Clock::now() - t0).count();
      do_not_optimize(cands);
      candidate_counts[wi] = cands;
      ns_samples[wi].push_back(dt / static_cast<double>(benign_queries.size()));
    }
  }

  for (std::size_t wi = 0; wi < kWidths.size(); ++wi) {
    const auto &idx = indices[wi];
    const BenchStats st = summarize(std::move(ns_samples[wi]));
    const double coverage =
        (100.0 * static_cast<double>(idx.indexed_rules)) / static_cast<double>(wildcard_patterns.size());
    const double cand_rate = static_cast<double>(candidate_counts[wi]) / static_cast<double>(benign_queries.size());
    std::println("  width={}: indexed={}/{} ({:.2f}%), unique_keys={}, prefilter={} B, cand/query={:.5f}, "
                 "lookup={:.2f} ns/query (range {:.2f}..{:.2f})",
                 kWidths[wi], idx.indexed_rules, wildcard_patterns.size(), coverage, idx.unique_keys,
                 idx.prefilter.size_bytes(), cand_rate, st.median, st.min_val, st.max_val);
  }
}

void bench_match_workload(std::string_view label, const nxdrop::RuleSnapshot &snap,
                          std::span<const std::string> queries, std::size_t num_runs) {
  if (queries.empty()) {
    std::println("  {:<10}: (no queries)", label);
    return;
  }

  std::vector<double> ns_samples;
  ns_samples.reserve(num_runs);
  std::uint64_t allow_cnt = 0;
  std::uint64_t block_cnt = 0;
  std::uint64_t rewrite_cnt = 0;

  for (std::size_t run = 0; run < num_runs; ++run) {
    std::uint64_t a = 0;
    std::uint64_t b = 0;
    std::uint64_t rw = 0;
    const auto t0 = Clock::now();
    for (const std::string &q : queries) {
      const auto res = snap.match(q);
      if (res.action == nxdrop::MatchAction::Allow) {
        ++a;
      } else if (res.action == nxdrop::MatchAction::Block) {
        ++b;
      } else {
        ++rw;
      }
    }
    const auto dt = std::chrono::duration<double, std::nano>(Clock::now() - t0).count();
    do_not_optimize(a ^ (b << 1U) ^ (rw << 2U));
    allow_cnt = a;
    block_cnt = b;
    rewrite_cnt = rw;
    ns_samples.push_back(dt / static_cast<double>(queries.size()));
  }

  const BenchStats st = summarize(std::move(ns_samples));
  const double qps = (st.median > 0.0) ? (1e9 / st.median) : 0.0;
  std::println("  {:<10}: {:.1f} ns/query (range {:.1f}..{:.1f}), {:.2f}M QPS [allow={}, block={}, rewrite={}]", label,
               st.median, st.min_val, st.max_val, qps / 1e6, allow_cnt, block_cnt, rewrite_cnt);
}

void bench_match_workload_parallel(std::string_view label, const nxdrop::RuleSnapshot &snap,
                                   std::span<const std::string> queries, std::size_t num_runs,
                                   std::size_t num_threads) {
  if (queries.empty() || num_threads <= 1) {
    return;
  }

  struct alignas(64) ThreadResult {
    std::uint64_t allow{0};
    std::uint64_t block{0};
    std::uint64_t rewrite{0};
  };

  std::vector<double> agg_ns_samples;
  agg_ns_samples.reserve(num_runs);
  const std::size_t total_queries = queries.size() * num_threads;

  for (std::size_t run = 0; run < num_runs; ++run) {
    std::vector<ThreadResult> results(num_threads);
    std::barrier start_barrier(static_cast<std::ptrdiff_t>(num_threads + 1));
    std::barrier end_barrier(static_cast<std::ptrdiff_t>(num_threads + 1));

    std::vector<std::thread> workers;
    workers.reserve(num_threads);
    for (std::size_t tid = 0; tid < num_threads; ++tid) {
      workers.emplace_back([&, tid] {
        const std::size_t offset = (tid * queries.size()) / num_threads;
        start_barrier.arrive_and_wait();
        std::uint64_t a = 0;
        std::uint64_t b = 0;
        std::uint64_t rw = 0;
        for (std::size_t i = 0; i < queries.size(); ++i) {
          const auto res = snap.match(queries[(offset + i) % queries.size()]);
          if (res.action == nxdrop::MatchAction::Allow) {
            ++a;
          } else if (res.action == nxdrop::MatchAction::Block) {
            ++b;
          } else {
            ++rw;
          }
        }
        results[tid] = ThreadResult{.allow = a, .block = b, .rewrite = rw};
        end_barrier.arrive_and_wait();
      });
    }

    start_barrier.arrive_and_wait();
    const auto t0 = Clock::now();
    end_barrier.arrive_and_wait();
    const auto dt = std::chrono::duration<double, std::nano>(Clock::now() - t0).count();

    for (auto &w : workers) {
      w.join();
    }

    std::uint64_t sink = 0;
    for (const auto &r : results) {
      sink ^= r.allow ^ (r.block << 1U) ^ (r.rewrite << 2U);
    }
    do_not_optimize(sink);
    agg_ns_samples.push_back(dt / static_cast<double>(total_queries));
  }

  const BenchStats st = summarize(std::move(agg_ns_samples));
  const double agg_qps = (st.median > 0.0) ? (1e9 / st.median) : 0.0;
  std::println("  {:<10}: {:.1f} ns/query agg (range {:.1f}..{:.1f}), {:.2f}M QPS total ({:.2f}M QPS/thread)", label,
               st.median, st.min_val, st.max_val, agg_qps / 1e6, (agg_qps / 1e6) / static_cast<double>(num_threads));
}

int run_bench(int argc, char **argv) {
  std::string list_path;
  std::size_t num_domains = 500000;
  std::size_t num_wildcards = 10000;
  std::size_t num_queries = 200000;
  std::size_t num_runs = 5;
  std::size_t block_pct = 20;
  std::size_t num_threads = std::max<std::size_t>(1, std::thread::hardware_concurrency());
  bool enable_jit = true;

  const auto args = std::span<char *>(argv, static_cast<std::size_t>(argc));
  for (std::size_t i = 1; i < args.size(); ++i) {
    const std::string_view arg(args[i]);
    if (arg == "--list" && i + 1 < args.size()) {
      list_path = args[++i];
    } else if (arg == "--domains" && i + 1 < args.size()) {
      num_domains = std::stoull(args[++i]);
    } else if (arg == "--wildcards" && i + 1 < args.size()) {
      num_wildcards = std::stoull(args[++i]);
    } else if (arg == "--queries" && i + 1 < args.size()) {
      num_queries = std::stoull(args[++i]);
    } else if (arg == "--runs" && i + 1 < args.size()) {
      num_runs = std::max<std::size_t>(1, std::stoull(args[++i]));
    } else if (arg == "--block-pct" && i + 1 < args.size()) {
      block_pct = std::min<std::size_t>(100, std::stoull(args[++i]));
    } else if (arg == "--threads" && i + 1 < args.size()) {
      num_threads = std::max<std::size_t>(1, std::stoull(args[++i]));
    } else if (arg == "--no-jit") {
      enable_jit = false;
    } else if (arg == "--help" || arg == "-h") {
      std::println("Usage: nxdrop_bench [--list <path>] [--domains N] [--wildcards M] [--queries Q] [--runs R] "
                   "[--block-pct P] [--threads T] [--no-jit]");
      return 0;
    }
  }

  Dataset ds;
  if (list_path.empty()) {
    ds = generate_synthetic_dataset(num_domains, num_wildcards, num_queries);
  } else {
    auto loaded = load_list_file(list_path, num_queries);
    if (!loaded.has_value()) {
      std::println(stderr, "error: failed to open list file: {}", list_path);
      return 1;
    }
    ds = std::move(*loaded);
  }

  std::println("=== nxdrop_bench ===");
  if (list_path.empty()) {
    std::println("Dataset: synthetic ({} domains + {} wildcards, {:.2f} MiB raw text)", num_domains, num_wildcards,
                 static_cast<double>(ds.raw_list.size()) / (1024.0 * 1024.0));
  } else {
    std::println("Dataset: {} ({:.2f} MiB raw text)", list_path,
                 static_cast<double>(ds.raw_list.size()) / (1024.0 * 1024.0));
  }

  const double rss_before = current_rss_mib();
  double parse_ms = 0.0;
  double build_ms = 0.0;
  std::shared_ptr<const nxdrop::RuleSnapshot> snap;
  {
    nxdrop::RuleCompiler compiler;
    compiler.set_jit_enabled(enable_jit);
    const auto t_parse0 = Clock::now();
    compiler.add_list(ds.raw_list, 0);
    parse_ms = std::chrono::duration<double, std::milli>(Clock::now() - t_parse0).count();

    const auto t_build0 = Clock::now();
    snap = compiler.build(1);
    build_ms = std::chrono::duration<double, std::milli>(Clock::now() - t_build0).count();
  }
  const double rss_after = current_rss_mib();

  std::println("\n=== RuleCompiler::build() ===");
  std::println("  parse_list:         {:.2f} ms", parse_ms);
  std::println("  compiler.build:     {:.2f} ms", build_ms);
  std::println("  rss_mib:            before={:.2f}, after={:.2f} (delta={:+.2f}), peak={:.2f}", rss_before, rss_after,
               rss_after - rss_before, peak_rss_mib());
  std::println("  active_rules:       {}", snap->rule_count);
  std::println("  tier1_rules:        {}", snap->tier1_domains.rule_count());
  std::println("  tier1_arena_bytes:  {} ({:.2f} MiB), table_bytes={} ({:.2f} MiB)", snap->tier1_domains.arena_bytes(),
               static_cast<double>(snap->tier1_domains.arena_bytes()) / (1024.0 * 1024.0),
               snap->tier1_domains.table_bytes(),
               static_cast<double>(snap->tier1_domains.table_bytes()) / (1024.0 * 1024.0));
  const auto bstats = snap->tier2_shortcuts.bucket_stats();
  std::println("  tier2_buckets:      {} (prefilter={}, {} B, overrides={})", snap->tier2_shortcuts.bucket_count(),
               snap->tier2_shortcuts.prefilter().uses_binary_fuse() ? "BinaryFuse8" : "Bloom",
               snap->tier2_shortcuts.prefilter().memory_bytes(), snap->tier2_override_shortcuts.bucket_count());
  std::println("  tier2_bucket_stats: unique_keys={}, single={}/{} ({:.1f}%), mean={:.2f}, p99={}, max={}",
               bstats.unique_keys, bstats.single_entry_buckets, bstats.unique_keys,
               bstats.unique_keys > 0 ? (100.0 * static_cast<double>(bstats.single_entry_buckets) /
                                         static_cast<double>(bstats.unique_keys))
                                      : 0.0,
               bstats.mean_bucket, bstats.p99_bucket, bstats.max_bucket);
  std::println("  tier3_fallback:     {} (overrides={})", snap->tier3_fallback_indices.size(),
               snap->tier3_override_indices.size());

  bench_prefilter(ds.wildcard_patterns, num_runs);
  bench_shortcut_widths(ds.wildcard_patterns, ds.benign_queries, num_runs);

  const auto mixed_queries = build_mixed_workload(ds, num_queries, block_pct);
  const std::string mixed_label = "mixed(" + std::to_string(block_pct) + "%)";

  std::println("\n=== RuleSnapshot::match() throughput — 1 thread ({} runs) ===", num_runs);
  bench_match_workload(mixed_label, *snap, mixed_queries, num_runs);
  bench_match_workload("allow", *snap, ds.benign_queries, num_runs);
  bench_match_workload("block", *snap, ds.blocked_sample_domains, num_runs);
  bench_match_workload("wildcard", *snap, ds.wildcard_sample_queries, num_runs);

  if (num_threads > 1) {
    std::println("\n=== RuleSnapshot::match() throughput — {} threads ({} runs) ===", num_threads, num_runs);
    bench_match_workload_parallel(mixed_label, *snap, mixed_queries, num_runs, num_threads);
    bench_match_workload_parallel("allow", *snap, ds.benign_queries, num_runs, num_threads);
    bench_match_workload_parallel("block", *snap, ds.blocked_sample_domains, num_runs, num_threads);
    bench_match_workload_parallel("wildcard", *snap, ds.wildcard_sample_queries, num_runs, num_threads);
  }

  return 0;
}

} // namespace

int main(int argc, char **argv) {
  try {
    return run_bench(argc, argv);
  } catch (const std::exception &ex) {
    (void)std::fputs("nxdrop_bench error: ", stderr);
    (void)std::fputs(ex.what(), stderr);
    (void)std::fputc('\n', stderr);
    return 1;
  } catch (...) {
    (void)std::fputs("nxdrop_bench error: unknown exception\n", stderr);
    return 1;
  }
}
