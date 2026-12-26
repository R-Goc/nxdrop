// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <span>
#include <update/ReleaseSignature.hpp>

namespace nxdrop {

// No release signing keys are trusted by default (fail-closed until a maintainer provisions one).
// Generate a keypair and C++ header with:
//   python3 scripts/release_sign.py keygen --key-id <id> --private-out <key.pem> --header-out ReleaseKeys.hpp
// Then configure CMake with:
//   -DNXDROP_RELEASE_KEYS_HEADER=/path/to/ReleaseKeys.hpp
inline constexpr std::span<const TrustedReleaseKey> kDefaultTrustedReleaseKeys{};

} // namespace nxdrop
