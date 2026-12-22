// SPDX-License-Identifier: BSD-3-Clause

#include <admin/PasswordHash.hpp>

#include <array>
#include <cctype>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <format>
#include <memory>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

constexpr std::uint32_t kArgon2Version13 = 19U;
constexpr std::uint32_t kMinMemoryKiB = 1024U;
constexpr std::uint32_t kMaxMemoryKiB = 262144U;
constexpr std::uint32_t kMinIterations = 1U;
constexpr std::uint32_t kMaxIterations = 16U;
constexpr std::uint32_t kMinLanes = 1U;
constexpr std::uint32_t kMaxLanes = 8U;
constexpr std::size_t kMinSaltBytes = 8U;
constexpr std::size_t kMaxSaltBytes = 64U;
constexpr std::size_t kMinHashBytes = 16U;
constexpr std::size_t kMaxHashBytes = 64U;

constexpr std::string_view kBase64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

struct EvpKdfDeleter {
  void operator()(EVP_KDF *ptr) const noexcept { EVP_KDF_free(ptr); }
};

struct EvpKdfCtxDeleter {
  void operator()(EVP_KDF_CTX *ptr) const noexcept { EVP_KDF_CTX_free(ptr); }
};

[[nodiscard]] std::string base64_encode_unpadded(std::span<const std::uint8_t> data) {
  std::string out;
  out.reserve(((data.size() + 2U) / 3U) * 4U);

  std::size_t i = 0;
  while (i + 3U <= data.size()) {
    const std::uint32_t v = (static_cast<std::uint32_t>(data[i]) << 16U) |
                            (static_cast<std::uint32_t>(data[i + 1U]) << 8U) | static_cast<std::uint32_t>(data[i + 2U]);
    out.push_back(kBase64Alphabet[(v >> 18U) & 0x3FU]);
    out.push_back(kBase64Alphabet[(v >> 12U) & 0x3FU]);
    out.push_back(kBase64Alphabet[(v >> 6U) & 0x3FU]);
    out.push_back(kBase64Alphabet[v & 0x3FU]);
    i += 3U;
  }

  const std::size_t rem = data.size() - i;
  if (rem == 1U) {
    const std::uint32_t v = static_cast<std::uint32_t>(data[i]) << 16U;
    out.push_back(kBase64Alphabet[(v >> 18U) & 0x3FU]);
    out.push_back(kBase64Alphabet[(v >> 12U) & 0x3FU]);
  } else if (rem == 2U) {
    const std::uint32_t v =
        (static_cast<std::uint32_t>(data[i]) << 16U) | (static_cast<std::uint32_t>(data[i + 1U]) << 8U);
    out.push_back(kBase64Alphabet[(v >> 18U) & 0x3FU]);
    out.push_back(kBase64Alphabet[(v >> 12U) & 0x3FU]);
    out.push_back(kBase64Alphabet[(v >> 6U) & 0x3FU]);
  }

  return out;
}

[[nodiscard]] int base64_decode_char(char c) noexcept {
  if (c >= 'A' && c <= 'Z') {
    return c - 'A';
  }
  if (c >= 'a' && c <= 'z') {
    return 26 + (c - 'a');
  }
  if (c >= '0' && c <= '9') {
    return 52 + (c - '0');
  }
  if (c == '+') {
    return 62;
  }
  if (c == '/') {
    return 63;
  }
  return -1;
}

[[nodiscard]] std::optional<std::vector<std::uint8_t>> base64_decode_unpadded(std::string_view input) {
  if (input.empty() || (input.size() % 4U) == 1U) {
    return std::nullopt;
  }

  std::vector<std::uint8_t> out;
  out.reserve((input.size() / 4U) * 3U + 2U);

  std::size_t i = 0;
  while (i + 4U <= input.size()) {
    const int a = base64_decode_char(input[i]);
    const int b = base64_decode_char(input[i + 1U]);
    const int c = base64_decode_char(input[i + 2U]);
    const int d = base64_decode_char(input[i + 3U]);
    if (a < 0 || b < 0 || c < 0 || d < 0) {
      return std::nullopt;
    }
    const std::uint32_t v = (static_cast<std::uint32_t>(a) << 18U) | (static_cast<std::uint32_t>(b) << 12U) |
                            (static_cast<std::uint32_t>(c) << 6U) | static_cast<std::uint32_t>(d);
    out.push_back(static_cast<std::uint8_t>((v >> 16U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((v >> 8U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>(v & 0xFFU));
    i += 4U;
  }

  const std::size_t rem = input.size() - i;
  if (rem == 2U) {
    const int a = base64_decode_char(input[i]);
    const int b = base64_decode_char(input[i + 1U]);
    if (a < 0 || b < 0 || (static_cast<unsigned>(b) & 0x0FU) != 0U) {
      return std::nullopt;
    }
    const std::uint32_t v = (static_cast<std::uint32_t>(a) << 18U) | (static_cast<std::uint32_t>(b) << 12U);
    out.push_back(static_cast<std::uint8_t>((v >> 16U) & 0xFFU));
  } else if (rem == 3U) {
    const int a = base64_decode_char(input[i]);
    const int b = base64_decode_char(input[i + 1U]);
    const int c = base64_decode_char(input[i + 2U]);
    if (a < 0 || b < 0 || c < 0 || (static_cast<unsigned>(c) & 0x03U) != 0U) {
      return std::nullopt;
    }
    const std::uint32_t v = (static_cast<std::uint32_t>(a) << 18U) | (static_cast<std::uint32_t>(b) << 12U) |
                            (static_cast<std::uint32_t>(c) << 6U);
    out.push_back(static_cast<std::uint8_t>((v >> 16U) & 0xFFU));
    out.push_back(static_cast<std::uint8_t>((v >> 8U) & 0xFFU));
  }

  return out;
}

[[nodiscard]] std::optional<std::uint32_t> parse_uint32_exact(std::string_view sv) noexcept {
  if (sv.empty()) {
    return std::nullopt;
  }
  std::uint32_t val = 0;
  const auto [ptr, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), val);
  if (ec != std::errc{} || ptr != sv.data() + sv.size()) {
    return std::nullopt;
  }
  return val;
}

struct ParsedPhc {
  std::uint32_t memcost{0};
  std::uint32_t iterations{0};
  std::uint32_t lanes{0};
  std::vector<std::uint8_t> salt;
  std::vector<std::uint8_t> hash;
};

[[nodiscard]] bool parse_params_segment(std::string_view seg, std::uint32_t &memcost, std::uint32_t &iterations,
                                        std::uint32_t &lanes) noexcept {
  const std::size_t c1 = seg.find(',');
  if (c1 == std::string_view::npos) {
    return false;
  }
  const std::size_t c2 = seg.find(',', c1 + 1U);
  if (c2 == std::string_view::npos || seg.find(',', c2 + 1U) != std::string_view::npos) {
    return false;
  }

  const std::string_view p_m = seg.substr(0, c1);
  const std::string_view p_t = seg.substr(c1 + 1U, c2 - (c1 + 1U));
  const std::string_view p_p = seg.substr(c2 + 1U);
  if (!p_m.starts_with("m=") || !p_t.starts_with("t=") || !p_p.starts_with("p=")) {
    return false;
  }

  const auto m_val = parse_uint32_exact(p_m.substr(2U));
  const auto t_val = parse_uint32_exact(p_t.substr(2U));
  const auto p_val = parse_uint32_exact(p_p.substr(2U));
  if (!m_val.has_value() || !t_val.has_value() || !p_val.has_value()) {
    return false;
  }
  if (*m_val < kMinMemoryKiB || *m_val > kMaxMemoryKiB || *t_val < kMinIterations || *t_val > kMaxIterations ||
      *p_val < kMinLanes || *p_val > kMaxLanes) {
    return false;
  }

  memcost = *m_val;
  iterations = *t_val;
  lanes = *p_val;
  return true;
}

[[nodiscard]] std::optional<ParsedPhc> parse_argon2id_phc(std::string_view phc_hash) {
  constexpr std::string_view kPrefix = "$argon2id$v=19$";
  if (!phc_hash.starts_with(kPrefix)) {
    return std::nullopt;
  }

  const std::string_view rest = phc_hash.substr(kPrefix.size());
  const std::size_t sep1 = rest.find('$');
  if (sep1 == std::string_view::npos) {
    return std::nullopt;
  }
  const std::size_t sep2 = rest.find('$', sep1 + 1U);
  if (sep2 == std::string_view::npos || rest.find('$', sep2 + 1U) != std::string_view::npos) {
    return std::nullopt;
  }

  const std::string_view params_seg = rest.substr(0, sep1);
  const std::string_view salt_b64 = rest.substr(sep1 + 1U, sep2 - (sep1 + 1U));
  const std::string_view hash_b64 = rest.substr(sep2 + 1U);

  ParsedPhc out{};
  if (!parse_params_segment(params_seg, out.memcost, out.iterations, out.lanes)) {
    return std::nullopt;
  }

  auto salt = base64_decode_unpadded(salt_b64);
  auto hash = base64_decode_unpadded(hash_b64);
  if (!salt.has_value() || !hash.has_value()) {
    return std::nullopt;
  }
  if (salt->size() < kMinSaltBytes || salt->size() > kMaxSaltBytes || hash->size() < kMinHashBytes ||
      hash->size() > kMaxHashBytes) {
    return std::nullopt;
  }

  out.salt = std::move(*salt);
  out.hash = std::move(*hash);
  return out;
}

[[nodiscard]] bool derive_argon2id(std::string_view password, std::span<const std::uint8_t> salt, std::uint32_t memcost,
                                   std::uint32_t iterations, std::uint32_t lanes, std::span<std::uint8_t> out_key) {
  const std::unique_ptr<EVP_KDF, EvpKdfDeleter> kdf(EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr));
  if (kdf == nullptr) {
    return false;
  }
  const std::unique_ptr<EVP_KDF_CTX, EvpKdfCtxDeleter> kctx(EVP_KDF_CTX_new(kdf.get()));
  if (kctx == nullptr) {
    return false;
  }

  std::vector<char> pass_buf(password.begin(), password.end());
  std::vector<std::uint8_t> salt_buf(salt.begin(), salt.end());

  std::uint32_t threads = 1U;
  std::uint32_t version = kArgon2Version13;

  std::array<OSSL_PARAM, 8> params = {
      OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, pass_buf.data(), pass_buf.size()),
      OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt_buf.data(), salt_buf.size()),
      OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_THREADS, &threads),
      OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
      OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memcost),
      OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &iterations),
      OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_VERSION, &version),
      OSSL_PARAM_construct_end(),
  };

  const int rc = EVP_KDF_derive(kctx.get(), out_key.data(), out_key.size(), params.data());
  if (!pass_buf.empty()) {
    OPENSSL_cleanse(pass_buf.data(), pass_buf.size());
  }
  if (!salt_buf.empty()) {
    OPENSSL_cleanse(salt_buf.data(), salt_buf.size());
  }
  return rc == 1;
}

} // namespace NXDROP_TU
} // namespace

Result<std::string> validate_admin_credentials(std::string_view username, std::string_view password) {
  while (!username.empty() && std::isspace(static_cast<unsigned char>(username.front())) != 0) {
    username.remove_prefix(1);
  }
  while (!username.empty() && std::isspace(static_cast<unsigned char>(username.back())) != 0) {
    username.remove_suffix(1);
  }
  if (username.empty() || username.size() > 64U) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                 .sys_errno = 0,
                                 .message = "admin username must be between 1 and 64 characters"});
  }
  for (const char ch : username) {
    const auto c = static_cast<unsigned char>(ch);
    if (c < 0x20U || c == 0x7FU) {
      return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                   .sys_errno = 0,
                                   .message = "admin username must not contain control characters"});
    }
  }
  if (password.size() < 8U || password.size() > 1024U) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                 .sys_errno = 0,
                                 .message = "admin password must be between 8 and 1024 bytes"});
  }
  if (password.contains('\0')) {
    return std::unexpected(Error{
        .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "admin password must not contain NUL bytes"});
  }
  return std::string(username);
}

Result<std::string> hash_password_argon2id(std::string_view password) {
  std::array<std::uint8_t, kArgon2idDefaultSaltBytes> salt{};
  if (RAND_bytes(salt.data(), static_cast<int>(salt.size())) != 1) {
    return std::unexpected(
        Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "RAND_bytes failed generating Argon2id salt"});
  }

  std::array<std::uint8_t, kArgon2idDefaultHashBytes> key{};
  if (!NXDROP_TU::derive_argon2id(password, salt, kArgon2idDefaultMemoryKiB, kArgon2idDefaultIterations,
                                  kArgon2idDefaultLanes, key)) {
    OPENSSL_cleanse(key.data(), key.size());
    return std::unexpected(
        Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "OpenSSL ARGON2ID derivation failed"});
  }

  const std::string salt_b64 = NXDROP_TU::base64_encode_unpadded(salt);
  const std::string hash_b64 = NXDROP_TU::base64_encode_unpadded(key);
  OPENSSL_cleanse(key.data(), key.size());

  return std::format("$argon2id$v=19$m={},t={},p={}${}${}", kArgon2idDefaultMemoryKiB, kArgon2idDefaultIterations,
                     kArgon2idDefaultLanes, salt_b64, hash_b64);
}

bool verify_password_argon2id(std::string_view password, std::string_view phc_hash) noexcept {
  try {
    const auto parsed = NXDROP_TU::parse_argon2id_phc(phc_hash);
    if (!parsed.has_value()) {
      return false;
    }

    std::vector<std::uint8_t> derived(parsed->hash.size());
    const bool ok =
        NXDROP_TU::derive_argon2id(password, parsed->salt, parsed->memcost, parsed->iterations, parsed->lanes, derived);
    const bool match = ok && CRYPTO_memcmp(derived.data(), parsed->hash.data(), derived.size()) == 0;
    OPENSSL_cleanse(derived.data(), derived.size());
    return match;
  } catch (...) {
    return false;
  }
}

bool is_valid_argon2id_phc(std::string_view phc_hash) noexcept {
  try {
    return NXDROP_TU::parse_argon2id_phc(phc_hash).has_value();
  } catch (...) {
    return false;
  }
}

} // namespace nxdrop
