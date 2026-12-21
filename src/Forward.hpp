// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <cstdint>

namespace nxdrop {

// common/
enum class ErrorCode : std::uint8_t;
struct Error;

// io/
struct SocketAddr;
struct FileHandle;
struct BufHandle;
struct FileReadReq;
struct Completion;
struct IoBackendConfig;
struct IoBackend;
class BufferPool;

// dns/
enum class BlockMode : std::uint8_t;
struct DnsHeader;
struct DnsQuestion;
struct DnsCacheKey;
struct DnsCacheKeyView;
enum class CacheLookupStatus : std::uint8_t;
struct CacheLookupResult;
struct DnsCacheConfig;
class DnsCache;
struct DnsServerConfig;
class DnsServer;

// coro/
struct SlabStats;
class SlabAllocator;
template <typename T = void> class Task;

// resolver/
struct DnsQueryView;
struct DnsResponse;
struct ResolverBackend;

// rules/
enum class MatchAction : std::uint8_t;
struct MatchResult;
struct RuleSnapshot;
class RuleStore;

} // namespace nxdrop
