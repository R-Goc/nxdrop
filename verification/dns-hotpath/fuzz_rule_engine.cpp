#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <dns/DnsMessage.hpp>
#include <rules/BinaryFuseFilter.hpp>
#include <rules/ClientMatcher.hpp>
#include <rules/RuleEngine.hpp>
#include <rules/RuleParser.hpp>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

[[noreturn]] void fail_invariant(const char *name, const char *detail) noexcept {
  (void)std::fprintf(stderr, "FORMAL VERIFICATION INVARIANT VIOLATION [%s]: %s\n", name, detail);
  std::abort();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, std::size_t size) {
  if (size == 0) {
    return 0;
  }

  const std::string_view input(reinterpret_cast<const char *>(data), size);

  // Split input into a rule list portion and a query/client portion on the first '\0' byte if present.
  const std::size_t nul = input.find('\0');
  const std::string_view list_text = (nul == std::string_view::npos) ? input : input.substr(0, nul);
  const std::string_view query_text = (nul == std::string_view::npos || nul + 1 >= input.size())
                                          ? std::string_view("ads.example.com")
                                          : input.substr(nul + 1, 255);

  // 1. Fuzz IP/CIDR and OpenWrt /tmp/dhcp.leases parsing.
  (void)nxdrop::IpAddr::parse(query_text);
  (void)nxdrop::CidrPrefix::parse(query_text);
  nxdrop::ClientRegistry registry;
  registry.load_dhcp_leases(list_text);
  static const nxdrop::IpAddr kClientIp = *nxdrop::IpAddr::parse("192.168.1.10");
  const nxdrop::ClientContext client = registry.resolve(kClientIp);

  // 2. Fuzz AdGuard DNS rule parser + 3-tier compiler + PCRE2 JIT matcher.
  nxdrop::RuleCompiler compiler;
  compiler.add_list(list_text, 0);
  const auto snapshot = compiler.build(1);
  if (snapshot == nullptr) {
    fail_invariant("snapshot_nonnull", "RuleCompiler::build returned nullptr");
  }

  const nxdrop::MatchQuery q{
      .qname = query_text,
      .qtype = static_cast<std::uint16_t>((data[0] % 32U) + 1U),
      .client = &client,
  };
  const nxdrop::MatchResult res = snapshot->match(q);
  if (res.action == nxdrop::MatchAction::Rewrite && !res.rewrite.has_value()) {
    fail_invariant("rewrite_payload", "MatchAction::Rewrite returned without DnsRewriteSpec");
  }

  // 3. Fuzz BinaryFuse8 zero-false-negative invariant on keys derived from input bytes.
  if (size >= 16) {
    std::vector<std::uint64_t> keys;
    const std::size_t count = std::min<std::size_t>(size / 8, 256);
    keys.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
      std::uint64_t k = 0;
      for (std::size_t b = 0; b < 8; ++b) {
        k = (k << 8U) | static_cast<std::uint64_t>(data[(i * 8) + b]);
      }
      keys.push_back(k);
    }
    nxdrop::BinaryFuse8 bf;
    if (bf.build(keys)) {
      for (const std::uint64_t k : keys) {
        if (!bf.contains(k)) {
          fail_invariant("binary_fuse_fn", "BinaryFuse8 returned false negative for inserted key");
        }
      }
    }
  }

  return 0;
}
