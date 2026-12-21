// SPDX-License-Identifier: BSD-3-Clause

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <rules/ListFetcher.hpp>
#include <string_view>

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

  // First byte selects a tight max_bytes bound so overflow and truncation boundaries are hit often.
  constexpr std::size_t kBounds[4] = {16U, 256U, 4096U, 65536U};
  const std::size_t max_bytes = kBounds[data[0] & 3U];
  const std::string_view raw(reinterpret_cast<const char *>(data + 1), size - 1);

  if (const auto chunked = nxdrop::detail::decode_chunked_body(raw, max_bytes); chunked.has_value()) {
    if (chunked->size() > max_bytes) {
      fail_invariant("chunked_max_bytes", "decode_chunked_body returned body larger than max_bytes");
    }
  }

  if (const auto resp = nxdrop::detail::parse_http1_response(raw, max_bytes); resp.has_value()) {
    if (resp->body.size() > max_bytes) {
      fail_invariant("http1_max_bytes", "parse_http1_response returned body larger than max_bytes");
    }
    if (resp->status_code < 0 || resp->status_code > 999) {
      fail_invariant("http1_status_range", "parse_http1_response returned out-of-range status code");
    }
  }

  return 0;
}
