// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <common/Result.hpp>
#include <cstdint>
#include <string>
#include <string_view>

namespace nxdrop {

// OWASP low-memory recommended Argon2id parameters for routers/low-RAM devices.
inline constexpr std::uint32_t kArgon2idDefaultMemoryKiB = 19456U;
inline constexpr std::uint32_t kArgon2idDefaultIterations = 2U;
inline constexpr std::uint32_t kArgon2idDefaultLanes = 1U;
inline constexpr std::size_t kArgon2idDefaultSaltBytes = 16U;
inline constexpr std::size_t kArgon2idDefaultHashBytes = 32U;

[[nodiscard]] Result<std::string> validate_admin_credentials(std::string_view username, std::string_view password);
[[nodiscard]] Result<std::string> hash_password_argon2id(std::string_view password);
[[nodiscard]] bool verify_password_argon2id(std::string_view password, std::string_view phc_hash) noexcept;
[[nodiscard]] bool is_valid_argon2id_phc(std::string_view phc_hash) noexcept;

} // namespace nxdrop
