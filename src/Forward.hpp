#pragma once

#include <cstdint>

namespace nxdrop {

// common/
enum class ErrorCode : std::uint8_t;
struct Error;

// io/
struct FileHandle;
struct BufHandle;
struct FileReadReq;
struct Completion;
struct IoBackendConfig;
struct IoBackend;
class BufferPool;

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
