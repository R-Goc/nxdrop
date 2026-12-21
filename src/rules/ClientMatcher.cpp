// SPDX-License-Identifier: BSD-3-Clause

#include <rules/ClientMatcher.hpp>

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <fstream>
#include <mutex>
#include <netinet/in.h>
#include <sstream>
#include <sys/stat.h>

namespace nxdrop {

namespace {
namespace NXDROP_TU {

constexpr char to_lower_ascii(char c) noexcept {
  if (c >= 'A' && c <= 'Z') {
    return static_cast<char>(c + ('a' - 'A'));
  }
  return c;
}

std::string lower_copy(std::string_view sv) {
  std::string out;
  out.reserve(sv.size());
  for (const char c : sv) {
    out.push_back(to_lower_ascii(c));
  }
  return out;
}

bool iequals_ascii(std::string_view a, std::string_view b) noexcept {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::size_t i = 0; i < a.size(); ++i) {
    if (to_lower_ascii(a[i]) != to_lower_ascii(b[i])) {
      return false;
    }
  }
  return true;
}

std::string_view trim_ascii(std::string_view sv) noexcept {
  while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' || sv.front() == '\n')) {
    sv.remove_prefix(1);
  }
  while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r' || sv.back() == '\n')) {
    sv.remove_suffix(1);
  }
  return sv;
}

void mask_host_bits(IpAddr &addr, std::uint8_t prefix_len) noexcept {
  const std::size_t total_bytes = addr.byte_len();
  const std::size_t full_bytes = prefix_len / 8U;
  const auto rem_bits = static_cast<std::uint8_t>(prefix_len % 8U);
  if (full_bytes < total_bytes) {
    if (rem_bits > 0) {
      const auto mask = static_cast<std::uint8_t>(0xFFU << (8U - rem_bits));
      addr.bytes[full_bytes] = static_cast<std::uint8_t>(addr.bytes[full_bytes] & mask);
      for (std::size_t i = full_bytes + 1; i < total_bytes; ++i) {
        addr.bytes[i] = 0;
      }
    } else {
      for (std::size_t i = full_bytes; i < total_bytes; ++i) {
        addr.bytes[i] = 0;
      }
    }
  }
}

bool entry_matches_client(const ClientMatcherEntry &entry, const ClientContext &client) noexcept {
  switch (entry.kind) {
  case ClientMatcherKind::Ip:
    return client.ip.valid() && client.ip == entry.ip;
  case ClientMatcherKind::Cidr:
    return client.ip.valid() && entry.cidr.contains(client.ip);
  case ClientMatcherKind::Name:
    return !client.name.empty() && iequals_ascii(client.name, entry.name);
  }
  return false;
}

std::size_t parse_dhcp_leases_into(std::string_view contents,
                                   std::unordered_map<IpAddr, std::string, IpAddrHash> &out) {
  std::size_t loaded = 0;
  std::size_t pos = 0;

  while (pos < contents.size()) {
    const std::size_t nl = contents.find('\n', pos);
    const std::size_t end = (nl == std::string_view::npos) ? contents.size() : nl;
    const std::string_view line = trim_ascii(contents.substr(pos, end - pos));
    pos = (nl == std::string_view::npos) ? contents.size() : nl + 1;

    if (line.empty() || line.front() == '#') {
      continue;
    }

    // Format: <expiry> <mac> <ip> <hostname> <client_id>
    std::array<std::string_view, 5> fields{};
    std::size_t field_count = 0;
    std::size_t cur = 0;
    while (cur < line.size() && field_count < fields.size()) {
      while (cur < line.size() && (line[cur] == ' ' || line[cur] == '\t')) {
        ++cur;
      }
      if (cur >= line.size()) {
        break;
      }
      const std::size_t start = cur;
      while (cur < line.size() && line[cur] != ' ' && line[cur] != '\t') {
        ++cur;
      }
      fields[field_count++] = line.substr(start, cur - start);
    }

    if (field_count < 4) {
      continue;
    }

    const std::string_view ip_str = fields[2];
    const std::string_view hostname = fields[3];
    if (hostname.empty() || hostname == "*") {
      continue;
    }

    if (auto ip = IpAddr::parse(ip_str); ip.has_value()) {
      out[*ip] = lower_copy(hostname);
      ++loaded;
    }
  }

  return loaded;
}

} // namespace NXDROP_TU
} // namespace

Result<IpAddr> IpAddr::parse(std::string_view text) noexcept {
  const std::string_view trimmed = NXDROP_TU::trim_ascii(text);
  if (trimmed.empty() || trimmed.size() >= INET6_ADDRSTRLEN) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid IP address length"});
  }

  std::array<char, INET6_ADDRSTRLEN> buf{};
  std::memcpy(buf.data(), trimmed.data(), trimmed.size());
  buf[trimmed.size()] = '\0';

  IpAddr out{};
  if (::inet_pton(AF_INET, buf.data(), out.bytes.data()) == 1) {
    out.family = IpFamily::V4;
    return out;
  }
  if (::inet_pton(AF_INET6, buf.data(), out.bytes.data()) == 1) {
    out.family = IpFamily::V6;
    return out;
  }

  return std::unexpected(
      Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid IP address syntax"});
}

IpAddr IpAddr::from_socket_addr(const SocketAddr &addr) noexcept {
  IpAddr out{};
  if (!addr.valid()) {
    return out;
  }
  if (addr.family() == AF_INET) {
    sockaddr_in in4{};
    std::memcpy(&in4, &addr.storage, sizeof(in4));
    out.family = IpFamily::V4;
    std::memcpy(out.bytes.data(), &in4.sin_addr, 4);
  } else if (addr.family() == AF_INET6) {
    sockaddr_in6 in6{};
    std::memcpy(&in6, &addr.storage, sizeof(in6));
    out.family = IpFamily::V6;
    std::memcpy(out.bytes.data(), &in6.sin6_addr, 16);
  }
  return out;
}

std::string IpAddr::to_string() const {
  if (!valid()) {
    return {};
  }
  std::array<char, INET6_ADDRSTRLEN> buf{};
  const int af = (family == IpFamily::V4) ? AF_INET : AF_INET6;
  if (::inet_ntop(af, bytes.data(), buf.data(), static_cast<socklen_t>(buf.size())) == nullptr) {
    return {};
  }
  return {buf.data()};
}

std::size_t IpAddrHash::operator()(const IpAddr &addr) const noexcept {
  std::uint64_t h = 14695981039346656037ULL;
  h ^= static_cast<std::uint64_t>(addr.family);
  h *= 1099511628211ULL;
  const std::size_t n = addr.byte_len();
  for (std::size_t i = 0; i < n; ++i) {
    h ^= static_cast<std::uint64_t>(addr.bytes[i]);
    h *= 1099511628211ULL;
  }
  return static_cast<std::size_t>(h);
}

Result<CidrPrefix> CidrPrefix::parse(std::string_view text) noexcept {
  const std::string_view trimmed = NXDROP_TU::trim_ascii(text);
  const std::size_t slash = trimmed.find('/');
  if (slash == std::string_view::npos || slash == 0 || slash + 1 >= trimmed.size()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid CIDR notation"});
  }

  auto ip_res = IpAddr::parse(trimmed.substr(0, slash));
  if (!ip_res) {
    return std::unexpected(ip_res.error());
  }

  const std::string_view len_sv = trimmed.substr(slash + 1);
  std::uint32_t plen = 0;
  const auto [ptr, ec] = std::from_chars(len_sv.data(), len_sv.data() + len_sv.size(), plen);
  if (ec != std::errc{} || ptr != len_sv.data() + len_sv.size()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid CIDR prefix length"});
  }

  const std::uint32_t max_bits = (ip_res->family == IpFamily::V4) ? 32U : 128U;
  if (plen > max_bits) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "CIDR prefix length out of range"});
  }

  CidrPrefix out{.network = *ip_res, .prefix_len = static_cast<std::uint8_t>(plen)};
  NXDROP_TU::mask_host_bits(out.network, out.prefix_len);
  return out;
}

bool CidrPrefix::contains(const IpAddr &addr) const noexcept {
  if (!network.valid() || addr.family != network.family) {
    return false;
  }
  const std::size_t full_bytes = prefix_len / 8U;
  const auto rem_bits = static_cast<std::uint8_t>(prefix_len % 8U);

  for (std::size_t i = 0; i < full_bytes; ++i) {
    if (addr.bytes[i] != network.bytes[i]) {
      return false;
    }
  }
  if (rem_bits > 0) {
    const auto mask = static_cast<std::uint8_t>(0xFFU << (8U - rem_bits));
    if ((addr.bytes[full_bytes] & mask) != (network.bytes[full_bytes] & mask)) {
      return false;
    }
  }
  return true;
}

bool ClientContext::has_tag(std::string_view tag) const noexcept {
  return std::ranges::any_of(tags, [tag](const std::string &t) noexcept { return NXDROP_TU::iequals_ascii(t, tag); });
}

Result<ClientMatcherEntry> parse_client_spec_entry(std::string_view token) {
  std::string_view sv = NXDROP_TU::trim_ascii(token);
  if (sv.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "empty client spec entry"});
  }

  bool negated = false;
  if (sv.front() == '~') {
    negated = true;
    sv.remove_prefix(1);
    sv = NXDROP_TU::trim_ascii(sv);
  }

  if (sv.size() >= 2 && ((sv.front() == '\'' && sv.back() == '\'') || (sv.front() == '"' && sv.back() == '"'))) {
    sv.remove_prefix(1);
    sv.remove_suffix(1);
  }

  if (sv.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "empty client spec value"});
  }

  if (sv.contains('/')) {
    if (auto cidr = CidrPrefix::parse(sv); cidr.has_value()) {
      return ClientMatcherEntry{
          .kind = ClientMatcherKind::Cidr, .negated = negated, .ip = {}, .cidr = *cidr, .name = {}};
    }
  }

  if (auto ip = IpAddr::parse(sv); ip.has_value()) {
    return ClientMatcherEntry{.kind = ClientMatcherKind::Ip, .negated = negated, .ip = *ip, .cidr = {}, .name = {}};
  }

  return ClientMatcherEntry{.kind = ClientMatcherKind::Name, .negated = negated, .name = NXDROP_TU::lower_copy(sv)};
}

bool matches_client_spec(std::span<const ClientMatcherEntry> entries, const ClientContext *client) noexcept {
  if (entries.empty()) {
    return true;
  }

  bool has_positive = false;
  bool matched_positive = false;

  for (const ClientMatcherEntry &entry : entries) {
    const bool hit = (client != nullptr) && NXDROP_TU::entry_matches_client(entry, *client);
    if (entry.negated) {
      if (hit) {
        return false;
      }
    } else {
      has_positive = true;
      if (hit) {
        matched_positive = true;
      }
    }
  }

  return !has_positive || matched_positive;
}

std::uint64_t hash_upstream_group(std::span<const UpstreamEndpoint> endpoints) {
  if (endpoints.empty()) {
    return 0;
  }
  std::uint64_t h = 14695981039346656037ULL;
  for (const UpstreamEndpoint &ep : endpoints) {
    const std::string url = format_upstream_url(ep);
    for (const char c : url) {
      h ^= static_cast<std::uint64_t>(static_cast<unsigned char>(c));
      h *= 1099511628211ULL;
    }
    h ^= 0ULL;
    h *= 1099511628211ULL;
  }
  return (h == 0) ? 1ULL : h;
}

void ClientRegistry::add_client(ClientDefinition def) {
  def.name = NXDROP_TU::lower_copy(def.name);
  for (std::string &tag : def.tags) {
    tag = NXDROP_TU::lower_copy(tag);
  }
  if (!def.upstreams.empty() && def.upstream_group_hash == 0) {
    def.upstream_group_hash = hash_upstream_group(def.upstreams);
  } else if (def.upstreams.empty()) {
    def.upstream_group_hash = 0;
  }
  const std::unique_lock lock(mu_);
  clients_.push_back(std::move(def));
}

void ClientRegistry::replace_static_clients(std::vector<ClientDefinition> defs) {
  for (ClientDefinition &def : defs) {
    def.name = NXDROP_TU::lower_copy(def.name);
    for (std::string &tag : def.tags) {
      tag = NXDROP_TU::lower_copy(tag);
    }
    if (!def.upstreams.empty() && def.upstream_group_hash == 0) {
      def.upstream_group_hash = hash_upstream_group(def.upstreams);
    } else if (def.upstreams.empty()) {
      def.upstream_group_hash = 0;
    }
  }
  const std::unique_lock lock(mu_);
  clients_ = std::move(defs);
}

void ClientRegistry::cache_rdns_name(const IpAddr &ip, std::string_view hostname) {
  if (!ip.valid()) {
    return;
  }
  const std::string_view trimmed = NXDROP_TU::trim_ascii(hostname);
  const std::unique_lock lock(mu_);
  if (trimmed.empty()) {
    rdns_cache_.erase(ip);
    return;
  }
  rdns_cache_[ip] = NXDROP_TU::lower_copy(trimmed);
}

std::size_t ClientRegistry::load_dhcp_leases(std::string_view contents) {
  const std::unique_lock lock(mu_);
  return NXDROP_TU::parse_dhcp_leases_into(contents, dhcp_leases_);
}

Result<bool> ClientRegistry::reload_dhcp_leases_if_changed(const std::string &path) {
  struct stat st{};
  if (::stat(path.c_str(), &st) != 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "stat failed on dhcp leases file"});
  }

  const auto mtime_sec = static_cast<std::int64_t>(st.st_mtim.tv_sec);
  const auto mtime_nsec = static_cast<std::int64_t>(st.st_mtim.tv_nsec);
  const auto size = static_cast<std::int64_t>(st.st_size);

  {
    const std::shared_lock lock(mu_);
    if (has_dhcp_stat_ && last_dhcp_mtime_sec_ == mtime_sec && last_dhcp_mtime_nsec_ == mtime_nsec &&
        last_dhcp_size_ == size) {
      return false;
    }
  }

  std::ifstream ifs(path, std::ios::binary);
  if (!ifs.is_open()) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to open dhcp leases file"});
  }
  std::ostringstream ss;
  ss << ifs.rdbuf();
  if (ifs.bad()) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to read dhcp leases file"});
  }

  std::unordered_map<IpAddr, std::string, IpAddrHash> next_leases;
  (void)NXDROP_TU::parse_dhcp_leases_into(ss.str(), next_leases);

  const std::unique_lock lock(mu_);
  if (has_dhcp_stat_ && last_dhcp_mtime_sec_ == mtime_sec && last_dhcp_mtime_nsec_ == mtime_nsec &&
      last_dhcp_size_ == size) {
    return false;
  }
  dhcp_leases_ = std::move(next_leases);
  has_dhcp_stat_ = true;
  last_dhcp_mtime_sec_ = mtime_sec;
  last_dhcp_mtime_nsec_ = mtime_nsec;
  last_dhcp_size_ = size;
  return true;
}

ClientContext ClientRegistry::resolve(const IpAddr &ip) const {
  ClientContext ctx{.ip = ip, .name = {}, .tags = {}, .filtering_enabled = true};
  if (!ip.valid()) {
    return ctx;
  }

  const std::shared_lock lock(mu_);
  for (const ClientDefinition &def : clients_) {
    const bool ip_match = std::ranges::any_of(def.ips, [&ip](const IpAddr &a) noexcept { return a == ip; });
    const bool cidr_match =
        !ip_match && std::ranges::any_of(def.cidrs, [&ip](const CidrPrefix &c) noexcept { return c.contains(ip); });
    if (ip_match || cidr_match) {
      if (ctx.name.empty() && !def.name.empty()) {
        ctx.name = def.name;
      }
      if (!def.filtering_enabled) {
        ctx.filtering_enabled = false;
      }
      for (const std::string &tag : def.tags) {
        if (!ctx.has_tag(tag)) {
          ctx.tags.push_back(tag);
        }
      }
      if (ctx.upstreams.empty() && !def.upstreams.empty()) {
        ctx.upstreams = def.upstreams;
        ctx.upstream_group_hash =
            (def.upstream_group_hash != 0) ? def.upstream_group_hash : hash_upstream_group(def.upstreams);
      }
    }
  }

  if (ctx.name.empty()) {
    if (const auto it = dhcp_leases_.find(ip); it != dhcp_leases_.end()) {
      ctx.name = it->second;
    } else if (const auto rit = rdns_cache_.find(ip); rit != rdns_cache_.end()) {
      ctx.name = rit->second;
    }
  }

  return ctx;
}

ClientContext ClientRegistry::resolve(const SocketAddr &peer) const { return resolve(IpAddr::from_socket_addr(peer)); }

std::vector<ClientDefinition> ClientRegistry::list_clients() const {
  const std::shared_lock lock(mu_);
  return clients_;
}

std::vector<DhcpLease> ClientRegistry::list_leases() const {
  std::vector<DhcpLease> out;
  {
    const std::shared_lock lock(mu_);
    out.reserve(dhcp_leases_.size());
    for (const auto &[ip, name] : dhcp_leases_) {
      out.push_back(DhcpLease{.ip = ip, .name = name});
    }
  }
  std::ranges::sort(out, [](const DhcpLease &a, const DhcpLease &b) {
    if (a.ip.family != b.ip.family) {
      return a.ip.family < b.ip.family;
    }
    if (a.ip.bytes != b.ip.bytes) {
      return a.ip.bytes < b.ip.bytes;
    }
    return a.name < b.name;
  });
  return out;
}

std::size_t ClientRegistry::client_count() const {
  const std::shared_lock lock(mu_);
  return clients_.size();
}

std::size_t ClientRegistry::lease_count() const {
  const std::shared_lock lock(mu_);
  return dhcp_leases_.size();
}

} // namespace nxdrop
