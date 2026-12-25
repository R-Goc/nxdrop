// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <common/Result.hpp>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace nxdrop {

inline constexpr std::size_t kDefaultMaxFileBytes = std::size_t{64} * 1024U * 1024U;

[[nodiscard]] Result<std::string> read_file_to_string(std::string_view path,
                                                      std::size_t max_bytes = kDefaultMaxFileBytes);

[[nodiscard]] Status write_file_atomic(std::string_view path, std::string_view data, std::uint32_t mode = 0640U);

[[nodiscard]] Result<bool> is_path_within_directory(std::string_view candidate_path, std::string_view base_dir);

namespace detail {
[[nodiscard]] std::uint64_t peek_atomic_write_seq() noexcept;
} // namespace detail

} // namespace nxdrop
