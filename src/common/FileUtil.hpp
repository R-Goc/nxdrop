// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <common/Result.hpp>
#include <cstddef>
#include <string>
#include <string_view>

namespace nxdrop {

inline constexpr std::size_t kDefaultMaxFileBytes = std::size_t{64} * 1024U * 1024U;

[[nodiscard]] Result<std::string> read_file_to_string(std::string_view path,
                                                      std::size_t max_bytes = kDefaultMaxFileBytes);

} // namespace nxdrop
