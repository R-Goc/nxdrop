#pragma once

#include <common/Result.hpp>
#include <dns/DnsCache.hpp>
#include <io/SocketUtil.hpp>
#include <resolver/ResolverBackend.hpp>
#include <vector>

namespace nxdrop {

struct ForwardingResolverConfig {
  std::vector<SocketAddr> upstreams;
  int upstream_timeout_ms{2000};
  DnsCacheConfig cache_config{};
};

[[nodiscard]] Result<ResolverBackend> create_forwarding_resolver(const ForwardingResolverConfig &config);

} // namespace nxdrop
