// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <cstdint>
#include <expected>
#include <string_view>

namespace nxdrop {

enum class ErrorCode : std::uint8_t {
  Ok = 0,
  InvalidArgument,
  NotSupported,
  ResourceExhausted,
  NotFound,
  IoError,
  WouldBlock,
  Closed,
  Internal,
};

struct Error {
  ErrorCode code{ErrorCode::Internal};
  int sys_errno{0};
  std::string_view message;

  constexpr bool operator==(const Error &) const = default;
};

template <typename T> using Result = std::expected<T, Error>;
using Status = std::expected<void, Error>;

constexpr std::string_view error_code_name(ErrorCode code) noexcept {
  switch (code) {
  case ErrorCode::Ok:
    return "Ok";
  case ErrorCode::InvalidArgument:
    return "InvalidArgument";
  case ErrorCode::NotSupported:
    return "NotSupported";
  case ErrorCode::ResourceExhausted:
    return "ResourceExhausted";
  case ErrorCode::NotFound:
    return "NotFound";
  case ErrorCode::IoError:
    return "IoError";
  case ErrorCode::WouldBlock:
    return "WouldBlock";
  case ErrorCode::Closed:
    return "Closed";
  case ErrorCode::Internal:
    return "Internal";
  }
  return "Unknown";
}

} // namespace nxdrop
