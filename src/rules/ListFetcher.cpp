// SPDX-License-Identifier: BSD-3-Clause

#include <rules/ListFetcher.hpp>

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <httplib.h>
#include <limits>
#include <memory>
#include <netdb.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

struct ParsedUrl {
  bool is_https{false};
  std::string host;
  std::uint16_t port{80};
  std::string path{"/"};
};

struct FetchMeta {
  std::string etag;
  std::string last_modified;
};

using detail::HttpRawResponse;

struct UniqueFd {
  int fd{-1};
  UniqueFd() = default;
  explicit UniqueFd(int f) noexcept : fd(f) {}
  ~UniqueFd() {
    if (fd >= 0) {
      ::close(fd);
    }
  }
  UniqueFd(const UniqueFd &) = delete;
  UniqueFd &operator=(const UniqueFd &) = delete;
  UniqueFd(UniqueFd &&other) noexcept : fd(other.fd) { other.fd = -1; }
  UniqueFd &operator=(UniqueFd &&other) noexcept {
    if (this != &other) {
      if (fd >= 0) {
        ::close(fd);
      }
      fd = other.fd;
      other.fd = -1;
    }
    return *this;
  }
  void reset() noexcept {
    if (fd >= 0) {
      ::close(fd);
      fd = -1;
    }
  }
};

struct AddrInfoDeleter {
  void operator()(addrinfo *ai) const noexcept {
    if (ai != nullptr) {
      ::freeaddrinfo(ai);
    }
  }
};

struct SslCtxDeleter {
  void operator()(SSL_CTX *ctx) const noexcept {
    if (ctx != nullptr) {
      SSL_CTX_free(ctx);
    }
  }
};

struct SslDeleter {
  void operator()(SSL *ssl) const noexcept {
    if (ssl != nullptr) {
      SSL_free(ssl);
    }
  }
};

[[nodiscard]] std::string_view trim_ascii(std::string_view sv) noexcept {
  while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' || sv.front() == '\n')) {
    sv.remove_prefix(1);
  }
  while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r' || sv.back() == '\n')) {
    sv.remove_suffix(1);
  }
  return sv;
}

[[nodiscard]] bool iequals_ascii(std::string_view a, std::string_view b) noexcept {
  if (a.size() != b.size()) {
    return false;
  }
  for (std::size_t i = 0; i < a.size(); ++i) {
    if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) {
      return false;
    }
  }
  return true;
}

[[nodiscard]] Result<ParsedUrl> parse_fetch_url(std::string_view url) {
  ParsedUrl out{};
  if (url.starts_with("http://")) {
    out.is_https = false;
    out.port = 80;
    url.remove_prefix(7);
  } else if (url.starts_with("https://")) {
    out.is_https = true;
    out.port = 443;
    url.remove_prefix(8);
  } else {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "filter list URL must be http or https"});
  }

  const std::size_t slash = url.find('/');
  const std::string_view authority = (slash == std::string_view::npos) ? url : url.substr(0, slash);
  out.path = (slash == std::string_view::npos) ? std::string("/") : std::string(url.substr(slash));

  std::string_view host_sv;
  std::string_view port_sv;
  if (!authority.empty() && authority.front() == '[') {
    const std::size_t close = authority.find(']');
    if (close == std::string_view::npos) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "unclosed IPv6 literal in URL"});
    }
    host_sv = authority.substr(1, close - 1);
    const std::string_view rest = authority.substr(close + 1);
    if (!rest.empty()) {
      if (rest.front() != ':') {
        return std::unexpected(
            Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "expected ':' after IPv6 host"});
      }
      port_sv = rest.substr(1);
    }
  } else {
    const std::size_t colon = authority.rfind(':');
    if (colon != std::string_view::npos && authority.find(':') == colon) {
      host_sv = authority.substr(0, colon);
      port_sv = authority.substr(colon + 1);
    } else {
      host_sv = authority;
    }
  }

  if (host_sv.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "filter list URL has empty host"});
  }
  out.host = std::string(host_sv);

  if (!port_sv.empty()) {
    std::uint32_t parsed = 0;
    const auto [ptr, ec] = std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(), parsed);
    if (ec != std::errc{} || ptr != port_sv.data() + port_sv.size() || parsed == 0 || parsed > 65535U) {
      return std::unexpected(
          Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "invalid port in filter list URL"});
    }
    out.port = static_cast<std::uint16_t>(parsed);
  }

  return out;
}

[[nodiscard]] FetchMeta read_meta_file(const std::string &meta_path) {
  FetchMeta meta{};
  std::ifstream ifs(meta_path, std::ios::binary);
  if (!ifs.is_open()) {
    return meta;
  }
  std::string line;
  while (std::getline(ifs, line)) {
    const std::string_view sv = trim_ascii(line);
    const std::size_t eq = sv.find('=');
    if (eq == std::string_view::npos) {
      continue;
    }
    const std::string_view key = trim_ascii(sv.substr(0, eq));
    const std::string_view val = trim_ascii(sv.substr(eq + 1));
    if (key == "etag") {
      meta.etag = std::string(val);
    } else if (key == "last_modified") {
      meta.last_modified = std::string(val);
    }
  }
  return meta;
}

[[nodiscard]] Status write_file_atomic(const std::string &dest_path, std::string_view data) {
  const std::string tmp_path = dest_path + ".tmp";
  UniqueFd fd(::open(tmp_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644));
  if (fd.fd < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "failed to open temp file for atomic write"});
  }

  std::size_t written = 0;
  while (written < data.size()) {
    const ssize_t n = ::write(fd.fd, data.data() + written, data.size() - written);
    if (n < 0) {
      if (errno == EINTR) {
        continue;
      }
      const int err = errno;
      fd.reset();
      (void)::unlink(tmp_path.c_str());
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "failed to write temp filter list file"});
    }
    written += static_cast<std::size_t>(n);
  }

  if (::fsync(fd.fd) != 0) {
    const int err = errno;
    fd.reset();
    (void)::unlink(tmp_path.c_str());
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "fsync failed on temp filter list file"});
  }
  fd.reset();

  if (::rename(tmp_path.c_str(), dest_path.c_str()) != 0) {
    const int err = errno;
    (void)::unlink(tmp_path.c_str());
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = err, .message = "rename failed on temp filter list file"});
  }
  return {};
}

[[nodiscard]] Status write_meta_file(const std::string &meta_path, const FetchMeta &meta) {
  std::string content;
  if (!meta.etag.empty()) {
    content += "etag=";
    content += meta.etag;
    content.push_back('\n');
  }
  if (!meta.last_modified.empty()) {
    content += "last_modified=";
    content += meta.last_modified;
    content.push_back('\n');
  }
  return write_file_atomic(meta_path, content);
}

[[nodiscard]] Result<std::string> decode_chunked_body_impl(std::string_view raw, std::size_t max_bytes) {
  std::string out;
  std::size_t pos = 0;
  while (pos < raw.size()) {
    const std::size_t crlf = raw.find("\r\n", pos);
    if (crlf == std::string_view::npos) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "malformed chunked HTTP body"});
    }
    std::string_view len_sv = trim_ascii(raw.substr(pos, crlf - pos));
    if (const std::size_t semi = len_sv.find(';'); semi != std::string_view::npos) {
      len_sv = trim_ascii(len_sv.substr(0, semi));
    }
    std::size_t chunk_len = 0;
    const auto [ptr, ec] = std::from_chars(len_sv.data(), len_sv.data() + len_sv.size(), chunk_len, 16);
    if (ec != std::errc{} || ptr != len_sv.data() + len_sv.size()) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "invalid hex chunk size in HTTP response"});
    }
    pos = crlf + 2;
    if (chunk_len == 0) {
      return out;
    }
    if (chunk_len > max_bytes - out.size()) {
      return std::unexpected(
          Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "filter list exceeds max_bytes"});
    }
    if (chunk_len > raw.size() - pos || raw.size() - pos - chunk_len < 2) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "truncated chunked HTTP body"});
    }
    out.append(raw.data() + pos, chunk_len);
    pos += chunk_len + 2;
  }
  return std::unexpected(
      Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "missing terminating chunk in HTTP body"});
}

[[nodiscard]] Result<HttpRawResponse> fetch_http(const ParsedUrl &u, const ListFetchRequest &req,
                                                 const FetchMeta &meta) {
  httplib::Client client(u.host, static_cast<int>(u.port));
  const int sec = std::max(1, req.timeout_ms / 1000);
  const int usec = (req.timeout_ms % 1000) * 1000;
  client.set_connection_timeout(sec, usec);
  client.set_read_timeout(sec, usec);
  client.set_write_timeout(sec, usec);

  httplib::Headers headers{{"User-Agent", "nxdrop/0.1"}};
  if (!meta.etag.empty()) {
    headers.emplace("If-None-Match", meta.etag);
  }
  if (!meta.last_modified.empty()) {
    headers.emplace("If-Modified-Since", meta.last_modified);
  }

  std::string body;
  bool exceeded = false;
  const httplib::Result res = client.Get(u.path, headers, [&](const char *data, std::size_t data_length) -> bool {
    if (data_length > req.max_bytes || body.size() > req.max_bytes - data_length) {
      exceeded = true;
      return false;
    }
    body.append(data, data_length);
    return true;
  });
  if (exceeded) {
    return std::unexpected(
        Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "filter list exceeds max_bytes"});
  }
  if (!res) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "HTTP GET request failed"});
  }

  HttpRawResponse out{};
  out.status_code = res->status;
  out.body = std::move(body);
  if (res->has_header("ETag")) {
    out.etag = res->get_header_value("ETag");
  }
  if (res->has_header("Last-Modified")) {
    out.last_modified = res->get_header_value("Last-Modified");
  }
  if (res->has_header("Location")) {
    out.location = res->get_header_value("Location");
  }
  return out;
}

[[nodiscard]] Result<UniqueFd> connect_tcp_with_timeout(const std::string &host, std::uint16_t port, int timeout_ms) {
  addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;

  addrinfo *raw_ai = nullptr;
  const std::string port_str = std::to_string(port);
  if (::getaddrinfo(host.c_str(), port_str.c_str(), &hints, &raw_ai) != 0 || raw_ai == nullptr) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "DNS resolution failed for filter list host"});
  }
  const std::unique_ptr<addrinfo, AddrInfoDeleter> ai_guard(raw_ai);

  timeval tv{};
  tv.tv_sec = std::max(1, timeout_ms / 1000);
  tv.tv_usec = static_cast<decltype(tv.tv_usec)>(timeout_ms % 1000) * 1000;

  for (const addrinfo *rp = raw_ai; rp != nullptr; rp = rp->ai_next) {
    const auto sock_type =
        static_cast<int>(static_cast<unsigned int>(rp->ai_socktype) | static_cast<unsigned int>(SOCK_CLOEXEC));
    UniqueFd fd(::socket(rp->ai_family, sock_type, rp->ai_protocol));
    if (fd.fd < 0) {
      continue;
    }
    (void)::setsockopt(fd.fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd.fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    if (::connect(fd.fd, rp->ai_addr, rp->ai_addrlen) == 0) {
      return fd;
    }
  }

  return std::unexpected(
      Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "TCP connect failed for HTTPS filter list"});
}

[[nodiscard]] Result<int> parse_http1_status_code(std::string_view status_line) noexcept {
  if (!status_line.starts_with("HTTP/1.")) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "malformed HTTP status line"});
  }
  const std::size_t sp1 = status_line.find(' ');
  if (sp1 == std::string_view::npos || sp1 + 4 > status_line.size()) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "malformed HTTP status line"});
  }
  const std::string_view code_sv = status_line.substr(sp1 + 1, 3);
  if (code_sv[0] < '0' || code_sv[0] > '9' || code_sv[1] < '0' || code_sv[1] > '9' || code_sv[2] < '0' ||
      code_sv[2] > '9') {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "invalid HTTP status code"});
  }
  unsigned int status_code = 0;
  const auto [ptr, ec] = std::from_chars(code_sv.data(), code_sv.data() + code_sv.size(), status_code);
  if (ec != std::errc{} || ptr != code_sv.data() + code_sv.size() || status_code < 100U || status_code > 599U) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "invalid HTTP status code"});
  }
  return static_cast<int>(status_code);
}

[[nodiscard]] Result<HttpRawResponse> parse_http1_response(std::string_view raw, std::size_t max_bytes) {
  const std::size_t hdr_end = raw.find("\r\n\r\n");
  if (hdr_end == std::string_view::npos) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "incomplete HTTP/1.1 response headers"});
  }

  const std::string_view header_block = raw.substr(0, hdr_end);
  const std::string_view raw_body = raw.substr(hdr_end + 4);

  const std::size_t first_crlf = header_block.find("\r\n");
  const std::string_view status_line =
      (first_crlf == std::string_view::npos) ? header_block : header_block.substr(0, first_crlf);
  const auto status_res = parse_http1_status_code(status_line);
  if (!status_res) {
    return std::unexpected(status_res.error());
  }
  const int status_code = *status_res;

  HttpRawResponse out{};
  out.status_code = status_code;
  bool chunked = false;
  std::optional<std::size_t> expected_content_length;

  std::size_t pos = (first_crlf == std::string_view::npos) ? header_block.size() : first_crlf + 2;
  while (pos < header_block.size()) {
    const std::size_t next = header_block.find("\r\n", pos);
    const std::string_view line =
        (next == std::string_view::npos) ? header_block.substr(pos) : header_block.substr(pos, next - pos);
    pos = (next == std::string_view::npos) ? header_block.size() : next + 2;

    const std::size_t colon = line.find(':');
    if (colon == std::string_view::npos) {
      continue;
    }
    const std::string_view name = trim_ascii(line.substr(0, colon));
    const std::string_view val = trim_ascii(line.substr(colon + 1));
    if (iequals_ascii(name, "ETag")) {
      out.etag = std::string(val);
    } else if (iequals_ascii(name, "Last-Modified")) {
      out.last_modified = std::string(val);
    } else if (iequals_ascii(name, "Location")) {
      out.location = std::string(val);
    } else if (iequals_ascii(name, "Transfer-Encoding") && iequals_ascii(val, "chunked")) {
      chunked = true;
    } else if (iequals_ascii(name, "Content-Length")) {
      std::size_t parsed_len = 0;
      const auto [cl_ptr, cl_ec] = std::from_chars(val.data(), val.data() + val.size(), parsed_len);
      if (cl_ec != std::errc{} || cl_ptr != val.data() + val.size()) {
        return std::unexpected(
            Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "invalid Content-Length header"});
      }
      expected_content_length = parsed_len;
    }
  }

  if (status_code == 200) {
    if (chunked) {
      auto decoded = decode_chunked_body_impl(raw_body, max_bytes);
      if (!decoded) {
        return std::unexpected(decoded.error());
      }
      out.body = std::move(*decoded);
    } else {
      if ((expected_content_length.has_value() && *expected_content_length > max_bytes) ||
          raw_body.size() > max_bytes) {
        return std::unexpected(
            Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "filter list exceeds max_bytes"});
      }
      if (expected_content_length.has_value() && raw_body.size() != *expected_content_length) {
        return std::unexpected(
            Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "HTTPS response body length mismatch"});
      }
      out.body = std::string(raw_body);
    }
  }
  return out;
}

[[nodiscard]] Result<HttpRawResponse> fetch_https(const ParsedUrl &u, const ListFetchRequest &req,
                                                  const FetchMeta &meta) {
  auto fd_res = connect_tcp_with_timeout(u.host, u.port, req.timeout_ms);
  if (!fd_res) {
    return std::unexpected(fd_res.error());
  }

  const std::unique_ptr<SSL_CTX, SslCtxDeleter> ctx(SSL_CTX_new(TLS_client_method()));
  if (!ctx) {
    return std::unexpected(
        Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "SSL_CTX_new failed for HTTPS fetcher"});
  }
  (void)SSL_CTX_set_default_verify_paths(ctx.get());
  SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);

  const std::unique_ptr<SSL, SslDeleter> ssl(SSL_new(ctx.get()));
  if (!ssl) {
    return std::unexpected(
        Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "SSL_new failed for HTTPS fetcher"});
  }
  (void)SSL_set_fd(ssl.get(), fd_res->fd);
  (void)SSL_set_tlsext_host_name(ssl.get(), u.host.c_str());
  X509_VERIFY_PARAM *vparam = SSL_get0_param(ssl.get());
  if (vparam != nullptr) {
    (void)X509_VERIFY_PARAM_set1_host(vparam, u.host.c_str(), u.host.size());
  }

  if (SSL_connect(ssl.get()) != 1) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "TLS handshake failed for HTTPS filter list"});
  }

  std::string http_req = "GET " + u.path + " HTTP/1.1\r\nHost: " + u.host;
  if (u.port != 443) {
    http_req += ":" + std::to_string(u.port);
  }
  http_req += "\r\nUser-Agent: nxdrop/0.1\r\nConnection: close\r\n";
  if (!meta.etag.empty()) {
    http_req += "If-None-Match: " + meta.etag + "\r\n";
  }
  if (!meta.last_modified.empty()) {
    http_req += "If-Modified-Since: " + meta.last_modified + "\r\n";
  }
  http_req += "\r\n";

  std::size_t sent = 0;
  while (sent < http_req.size()) {
    const int n = SSL_write(ssl.get(), http_req.data() + sent, static_cast<int>(http_req.size() - sent));
    if (n <= 0) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "SSL_write failed for HTTPS filter list"});
    }
    sent += static_cast<std::size_t>(n);
  }

  std::string raw_resp;
  std::array<char, 16384> buf{};
  const std::size_t max_raw = (req.max_bytes <= std::numeric_limits<std::size_t>::max() - 65536U)
                                  ? (req.max_bytes + 65536U)
                                  : std::numeric_limits<std::size_t>::max();
  while (true) {
    const int n = SSL_read(ssl.get(), buf.data(), static_cast<int>(buf.size()));
    if (n > 0) {
      const auto un = static_cast<std::size_t>(n);
      if (un > max_raw || raw_resp.size() > max_raw - un) {
        return std::unexpected(
            Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "HTTPS response exceeds max_bytes"});
      }
      raw_resp.append(buf.data(), un);
      continue;
    }
    const int ssl_err = SSL_get_error(ssl.get(), n);
    if (ssl_err == SSL_ERROR_ZERO_RETURN) {
      break;
    }
    if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE) {
      continue;
    }
    if (ssl_err == SSL_ERROR_SYSCALL && errno == EINTR) {
      continue;
    }
    return std::unexpected(Error{.code = ErrorCode::IoError,
                                 .sys_errno = (ssl_err == SSL_ERROR_SYSCALL) ? errno : 0,
                                 .message = "TLS read error or premature EOF while fetching filter list"});
  }
  (void)SSL_shutdown(ssl.get());
  return parse_http1_response(raw_resp, req.max_bytes);
}

[[nodiscard]] bool is_redirect_status(int status_code) noexcept {
  return status_code == 301 || status_code == 302 || status_code == 303 || status_code == 307 || status_code == 308;
}

[[nodiscard]] std::string format_parsed_url(const ParsedUrl &u) {
  std::string out = u.is_https ? "https://" : "http://";
  const bool is_ipv6 = u.host.contains(':');
  if (is_ipv6) {
    out.push_back('[');
  }
  out += u.host;
  if (is_ipv6) {
    out.push_back(']');
  }
  const std::uint16_t default_port = u.is_https ? 443 : 80;
  if (u.port != default_port) {
    out.push_back(':');
    out += std::to_string(u.port);
  }
  out += u.path;
  return out;
}

[[nodiscard]] Result<ParsedUrl> resolve_redirect_parsed(const ParsedUrl &current, std::string_view raw_location) {
  const std::string_view loc = trim_ascii(raw_location);
  if (loc.empty()) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "redirect missing Location header"});
  }
  if (loc.starts_with("http://") || loc.starts_with("https://")) {
    auto next = parse_fetch_url(loc);
    if (!next) {
      return std::unexpected(next.error());
    }
    if (current.is_https && !next->is_https) {
      return std::unexpected(Error{
          .code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "refused HTTPS to HTTP redirect downgrade"});
    }
    return next;
  }
  if (loc.starts_with("//")) {
    const std::string full = std::string(current.is_https ? "https:" : "http:") + std::string(loc);
    return parse_fetch_url(full);
  }
  ParsedUrl next = current;
  if (loc.front() == '/') {
    next.path = std::string(loc);
    return next;
  }
  const std::size_t last_slash = current.path.rfind('/');
  const std::string_view base_dir = (last_slash == std::string::npos)
                                        ? std::string_view("/")
                                        : std::string_view(current.path).substr(0, last_slash + 1);
  next.path = std::string(base_dir) + std::string(loc);
  return next;
}

[[nodiscard]] Status ensure_parent_directory(const std::string &dest_path) {
  const std::filesystem::path parent = std::filesystem::path(dest_path).parent_path();
  if (parent.empty()) {
    return {};
  }
  std::error_code ec;
  std::filesystem::create_directories(parent, ec);
  if (ec) {
    return std::unexpected(Error{.code = ErrorCode::IoError,
                                 .sys_errno = ec.value(),
                                 .message = "failed to create parent directory for filter list"});
  }
  return {};
}

} // namespace NXDROP_TU
} // namespace

namespace detail {

Result<std::string> decode_chunked_body(std::string_view raw, std::size_t max_bytes) {
  return NXDROP_TU::decode_chunked_body_impl(raw, max_bytes);
}

Result<HttpRawResponse> parse_http1_response(std::string_view raw, std::size_t max_bytes) {
  return NXDROP_TU::parse_http1_response(raw, max_bytes);
}

Result<std::string> resolve_redirect_url(std::string_view base_url, std::string_view location) {
  auto base = NXDROP_TU::parse_fetch_url(base_url);
  if (!base) {
    return std::unexpected(base.error());
  }
  auto next = NXDROP_TU::resolve_redirect_parsed(*base, location);
  if (!next) {
    return std::unexpected(next.error());
  }
  return NXDROP_TU::format_parsed_url(*next);
}

} // namespace detail

Result<ListFetchResult> fetch_filter_list(const ListFetchRequest &req) {
  if (req.url.empty() || req.dest_path.empty()) {
    return std::unexpected(Error{.code = ErrorCode::InvalidArgument,
                                 .sys_errno = 0,
                                 .message = "filter list fetch requires non-empty url and dest_path"});
  }

  auto parsed = NXDROP_TU::parse_fetch_url(req.url);
  if (!parsed) {
    return std::unexpected(parsed.error());
  }

  const std::string meta_path = req.dest_path + ".meta";
  NXDROP_TU::FetchMeta meta{};
  struct stat st{};
  if (::stat(req.dest_path.c_str(), &st) == 0) {
    meta = NXDROP_TU::read_meta_file(meta_path);
  }

  constexpr int kMaxRedirects = 5;
  Result<detail::HttpRawResponse> raw_res = std::unexpected(Error{});
  for (int hop = 0; hop <= kMaxRedirects; ++hop) {
    raw_res = parsed->is_https ? NXDROP_TU::fetch_https(*parsed, req, meta) : NXDROP_TU::fetch_http(*parsed, req, meta);
    if (!raw_res) {
      return std::unexpected(raw_res.error());
    }
    if (!NXDROP_TU::is_redirect_status(raw_res->status_code)) {
      break;
    }
    if (hop == kMaxRedirects) {
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "too many HTTP redirects fetching filter list"});
    }
    auto next = NXDROP_TU::resolve_redirect_parsed(*parsed, raw_res->location);
    if (!next) {
      return std::unexpected(next.error());
    }
    *parsed = std::move(*next);
  }

  if (raw_res->status_code == 304) {
    return ListFetchResult{
        .status_code = 304,
        .updated = false,
        .not_modified = true,
        .bytes_written = 0,
        .etag = raw_res->etag.empty() ? meta.etag : raw_res->etag,
        .last_modified = raw_res->last_modified.empty() ? meta.last_modified : raw_res->last_modified,
    };
  }

  if (raw_res->status_code != 200) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "unexpected HTTP status fetching filter list"});
  }

  if (raw_res->body.size() > req.max_bytes) {
    return std::unexpected(
        Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "filter list exceeds max_bytes"});
  }

  if (const auto dir_st = NXDROP_TU::ensure_parent_directory(req.dest_path); !dir_st) {
    return std::unexpected(dir_st.error());
  }

  if (const auto wr = NXDROP_TU::write_file_atomic(req.dest_path, raw_res->body); !wr) {
    return std::unexpected(wr.error());
  }

  if (!raw_res->etag.empty() || !raw_res->last_modified.empty()) {
    const NXDROP_TU::FetchMeta next_meta{.etag = raw_res->etag, .last_modified = raw_res->last_modified};
    [[maybe_unused]] const auto meta_st = NXDROP_TU::write_meta_file(meta_path, next_meta);
  }

  return ListFetchResult{
      .status_code = 200,
      .updated = true,
      .not_modified = false,
      .bytes_written = raw_res->body.size(),
      .etag = std::move(raw_res->etag),
      .last_modified = std::move(raw_res->last_modified),
  };
}

} // namespace nxdrop
