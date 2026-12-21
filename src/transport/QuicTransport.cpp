// SPDX-License-Identifier: BSD-3-Clause

#include <transport/DnsTransport.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <dns/DnsMessage.hpp>
#include <memory>
#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <string>
#include <string_view>
#include <sys/socket.h>
#include <transport/Ngtcp2Compat.hpp>
#include <unistd.h>
#include <vector>

namespace nxdrop {
namespace {
namespace NXDROP_TU {

using Clock = std::chrono::steady_clock;

constexpr std::size_t kMaxQuicUdpPayload = 1452;
constexpr std::size_t kMaxQuicDnsRecvSize = 65537;

[[nodiscard]] ngtcp2_tstamp quic_now_ns() noexcept {
  return static_cast<ngtcp2_tstamp>(
      std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count());
}

void quic_rand_cb(std::uint8_t *dest, std::size_t destlen, const ngtcp2_rand_ctx * /*rand_ctx*/) {
  (void)RAND_bytes(dest, static_cast<int>(destlen));
}

int quic_get_new_cid_cb(ngtcp2_conn * /*conn*/, ngtcp2_cid *cid, std::uint8_t *token, std::size_t cidlen,
                        void * /*user_data*/) {
  if (RAND_bytes(cid->data, static_cast<int>(cidlen)) != 1) {
    return NGTCP2_ERR_CALLBACK_FAILURE;
  }
  cid->datalen = cidlen;
  if (RAND_bytes(token, NGTCP2_STATELESS_RESET_TOKENLEN) != 1) {
    return NGTCP2_ERR_CALLBACK_FAILURE;
  }
  return 0;
}

struct QuicClientBase {
  int fd{-1};
  SocketAddr local_addr{};
  SocketAddr remote_addr{};
  SSL_CTX *ssl_ctx{nullptr};
  SSL *ssl{nullptr};
  ngtcp2_crypto_ossl_ctx *ossl_ctx{nullptr};
  ngtcp2_conn *conn{nullptr};
  nghttp3_conn *h3_conn{nullptr};
  ngtcp2_crypto_conn_ref conn_ref{};
  bool handshake_done{false};
  bool done{false};
  bool failed{false};

  QuicClientBase() = default;
  ~QuicClientBase() {
    if (h3_conn != nullptr) {
      nghttp3_conn_del(h3_conn);
    }
    if (conn != nullptr) {
      ngtcp2_conn_del(conn);
    }
    if (ssl != nullptr) {
      SSL_set_app_data(ssl, nullptr);
    }
    if (ossl_ctx != nullptr) {
      ngtcp2_crypto_ossl_ctx_del(ossl_ctx);
    }
    if (ssl != nullptr) {
      SSL_free(ssl);
    }
    if (ssl_ctx != nullptr) {
      SSL_CTX_free(ssl_ctx);
    }
    if (fd >= 0) {
      ::close(fd);
    }
  }
  QuicClientBase(const QuicClientBase &) = delete;
  QuicClientBase &operator=(const QuicClientBase &) = delete;
  QuicClientBase(QuicClientBase &&) = delete;
  QuicClientBase &operator=(QuicClientBase &&) = delete;
};

// NOLINTNEXTLINE(misc-const-correctness)
ngtcp2_conn *get_conn_from_ref(ngtcp2_crypto_conn_ref *ref) {
  const auto *base = static_cast<QuicClientBase *>(ref->user_data);
  return base->conn;
}

[[nodiscard]] Status init_quic_client_base(QuicClientBase &base, const UpstreamEndpoint &endpoint,
                                           std::span<const unsigned char> alpn_wire, const ngtcp2_callbacks &callbacks,
                                           void *user_data) {
  ensure_quic_crypto_init();

  auto remote_res = resolve_endpoint_addr(endpoint);
  if (!remote_res) {
    return std::unexpected(remote_res.error());
  }
  base.remote_addr = *remote_res;

  base.fd = ::socket(base.remote_addr.family(), SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (base.fd < 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "QUIC UDP socket creation failed"});
  }
  if (::connect(base.fd, base.remote_addr.raw(), base.remote_addr.len) < 0) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "QUIC UDP connect failed"});
  }
  auto local_res = get_bound_addr(base.fd);
  if (!local_res) {
    return std::unexpected(local_res.error());
  }
  base.local_addr = *local_res;

  base.ssl_ctx = SSL_CTX_new(TLS_client_method());
  if (base.ssl_ctx == nullptr) {
    return std::unexpected(Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "SSL_CTX_new failed"});
  }
  SSL_CTX_set_min_proto_version(base.ssl_ctx, TLS1_3_VERSION);
  SSL_CTX_set_max_proto_version(base.ssl_ctx, TLS1_3_VERSION);
  if (endpoint.insecure_skip_verify) {
    SSL_CTX_set_verify(base.ssl_ctx, SSL_VERIFY_NONE, nullptr);
  } else {
    SSL_CTX_set_default_verify_paths(base.ssl_ctx);
    SSL_CTX_set_verify(base.ssl_ctx, SSL_VERIFY_PEER, nullptr);
  }
  if (!alpn_wire.empty()) {
    SSL_CTX_set_alpn_protos(base.ssl_ctx, alpn_wire.data(), static_cast<unsigned int>(alpn_wire.size()));
  }

  base.ssl = SSL_new(base.ssl_ctx);
  if (base.ssl == nullptr) {
    return std::unexpected(Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "SSL_new failed"});
  }
  SSL_set_connect_state(base.ssl);
  if (!endpoint.host.empty() && !SocketAddr::parse(endpoint.host, 0).has_value()) {
    SSL_set_tlsext_host_name(base.ssl, endpoint.host.c_str());
  }

  base.conn_ref.get_conn = &get_conn_from_ref;
  base.conn_ref.user_data = &base;
  SSL_set_app_data(base.ssl, &base.conn_ref);

  if (ngtcp2_crypto_ossl_configure_client_session(base.ssl) != 0) {
    return std::unexpected(Error{
        .code = ErrorCode::Internal, .sys_errno = 0, .message = "ngtcp2_crypto_ossl_configure_client_session failed"});
  }
  if (ngtcp2_crypto_ossl_ctx_new(&base.ossl_ctx, base.ssl) != 0) {
    return std::unexpected(
        Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "ngtcp2_crypto_ossl_ctx_new failed"});
  }

  ngtcp2_cid dcid{};
  ngtcp2_cid scid{};
  dcid.datalen = 16;
  scid.datalen = 16;
  (void)RAND_bytes(dcid.data, static_cast<int>(dcid.datalen));
  (void)RAND_bytes(scid.data, static_cast<int>(scid.datalen));

  ngtcp2_path path{};
  path.local.addr = base.local_addr.raw();
  path.local.addrlen = base.local_addr.len;
  path.remote.addr = base.remote_addr.raw();
  path.remote.addrlen = base.remote_addr.len;

  ngtcp2_settings settings{};
  ngtcp2_settings_default(&settings);
  settings.initial_ts = quic_now_ns();

  ngtcp2_transport_params params{};
  ngtcp2_transport_params_default(&params);
  params.initial_max_streams_bidi = 128;
  params.initial_max_streams_uni = 16;
  params.initial_max_stream_data_bidi_local = 65536;
  params.initial_max_stream_data_bidi_remote = 65536;
  params.initial_max_stream_data_uni = 65536;
  params.initial_max_data = 262144;
  params.max_idle_timeout = 10 * NGTCP2_SECONDS;

  if (ngtcp2_conn_client_new(&base.conn, &dcid, &scid, &path, NGTCP2_PROTO_VER_V1, &callbacks, &settings, &params,
                             nullptr, user_data) != 0) {
    return std::unexpected(
        Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "ngtcp2_conn_client_new failed"});
  }
  ngtcp2_conn_set_tls_native_handle(base.conn, base.ossl_ctx);
  return {};
}

void send_quic_close_best_effort(const QuicClientBase &base) noexcept {
  if (base.conn == nullptr || base.fd < 0) {
    return;
  }
  std::array<std::uint8_t, kMaxQuicUdpPayload> pkt{};
  ngtcp2_path_storage ps{};
  ngtcp2_path_storage_zero(&ps);
  ngtcp2_pkt_info pi{};
  ngtcp2_ccerr ccerr{};
  ngtcp2_ccerr_default(&ccerr);
  const ngtcp2_ssize n =
      ngtcp2_conn_write_connection_close(base.conn, &ps.path, &pi, pkt.data(), pkt.size(), &ccerr, quic_now_ns());
  if (n > 0) {
    (void)::send(base.fd, pkt.data(), static_cast<std::size_t>(n), MSG_NOSIGNAL);
  }
}

[[nodiscard]] Status poll_and_read_quic(QuicClientBase &base, Clock::time_point deadline) {
  const auto now_tp = Clock::now();
  if (now_tp >= deadline) {
    return std::unexpected(Error{.code = ErrorCode::WouldBlock, .sys_errno = ETIMEDOUT, .message = "QUIC timeout"});
  }
  const auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now_tp).count();
  int wait_ms = rem_ms > 0 ? static_cast<int>(rem_ms) : 1;

  const ngtcp2_tstamp now_ns = quic_now_ns();
  const ngtcp2_tstamp expiry = detail::quic_conn_expiry(base.conn);
  if (expiry <= now_ns) {
    if (ngtcp2_conn_handle_expiry(base.conn, now_ns) != 0) {
      return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "QUIC expiry failed"});
    }
    return {};
  }
  if (expiry != UINT64_MAX) {
    const auto exp_ms = static_cast<int>((expiry - now_ns) / 1000000ULL) + 1;
    wait_ms = std::min(wait_ms, exp_ms);
  }

  pollfd pfd{};
  pfd.fd = base.fd;
  pfd.events = POLLIN;
  const int prc = ::poll(&pfd, 1, wait_ms);
  if (prc < 0) {
    if (errno == EINTR) {
      return {};
    }
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "QUIC poll failed"});
  }
  if (prc == 0) {
    if (ngtcp2_conn_handle_expiry(base.conn, quic_now_ns()) != 0) {
      return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "QUIC expiry failed"});
    }
    return {};
  }

  std::array<std::uint8_t, 4096> pkt{};
  ngtcp2_path path{};
  path.local.addr = base.local_addr.raw();
  path.local.addrlen = base.local_addr.len;
  path.remote.addr = base.remote_addr.raw();
  path.remote.addrlen = base.remote_addr.len;
  ngtcp2_pkt_info pi{};

  while (true) {
    const ssize_t n = ::recv(base.fd, pkt.data(), pkt.size(), 0);
    if (n < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK) {
        break;
      }
      if (errno == EINTR) {
        continue;
      }
      return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "QUIC recv failed"});
    }
    const int rc = ngtcp2_conn_read_pkt(base.conn, &path, &pi, pkt.data(), static_cast<std::size_t>(n), quic_now_ns());
    if (base.failed) {
      return std::unexpected(
          Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "QUIC response exceeds max DNS size"});
    }
    if (rc != 0) {
      if (rc == NGTCP2_ERR_DRAINING || rc == NGTCP2_ERR_CLOSING) {
        base.done = true;
        break;
      }
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "ngtcp2_conn_read_pkt failed"});
    }
  }
  return {};
}

// --- DoQ (RFC 9250) ---

struct DoqClientState {
  QuicClientBase base;
  std::vector<std::byte> send_buf;
  std::size_t send_offset{0};
  std::int64_t stream_id{-1};
  std::vector<std::byte> recv_buf;
};

int doq_handshake_completed_cb(ngtcp2_conn * /*conn*/, void *user_data) {
  auto *st = static_cast<DoqClientState *>(user_data);
  st->base.handshake_done = true;
  return 0;
}

int doq_recv_stream_data_cb(ngtcp2_conn *conn, std::uint32_t flags, std::int64_t stream_id, std::uint64_t /*offset*/,
                            const std::uint8_t *data, std::size_t datalen, void *user_data,
                            void * /*stream_user_data*/) {
  auto *st = static_cast<DoqClientState *>(user_data);
  if (stream_id != st->stream_id) {
    return 0;
  }
  if (datalen > 0) {
    if (datalen > kMaxQuicDnsRecvSize || st->recv_buf.size() > kMaxQuicDnsRecvSize - datalen) {
      st->base.failed = true;
      st->base.done = true;
      return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    const auto *ptr = reinterpret_cast<const std::byte *>(data);
    st->recv_buf.insert(st->recv_buf.end(), ptr, ptr + datalen);
    ngtcp2_conn_extend_max_stream_offset(conn, stream_id, datalen);
    ngtcp2_conn_extend_max_offset(conn, datalen);
  }
  if (st->recv_buf.size() >= 2) {
    const std::size_t expected = (static_cast<std::size_t>(std::to_integer<std::uint8_t>(st->recv_buf[0])) << 8U) |
                                 static_cast<std::size_t>(std::to_integer<std::uint8_t>(st->recv_buf[1]));
    if (st->recv_buf.size() >= 2 + expected) {
      st->base.done = true;
    }
  }
  if ((flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0U) {
    st->base.done = true;
  }
  return 0;
}

[[nodiscard]] Status doq_flush_packets(DoqClientState &st) {
  if (st.base.handshake_done && st.stream_id < 0 &&
      ngtcp2_conn_open_bidi_stream(st.base.conn, &st.stream_id, nullptr) != 0) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "DoQ open_bidi_stream failed"});
  }

  std::array<std::uint8_t, kMaxQuicUdpPayload> pkt{};
  ngtcp2_path_storage ps{};
  ngtcp2_pkt_info pi{};
  const ngtcp2_tstamp ts = quic_now_ns();

  while (true) {
    ngtcp2_path_storage_zero(&ps);
    std::int64_t sid = -1;
    std::uint32_t wflags = NGTCP2_WRITE_STREAM_FLAG_NONE;
    ngtcp2_vec datav{};
    std::size_t datavcnt = 0;

    if (st.stream_id >= 0 && st.send_offset < st.send_buf.size()) {
      sid = st.stream_id;
      wflags = NGTCP2_WRITE_STREAM_FLAG_FIN;
      datav.base = reinterpret_cast<std::uint8_t *>(st.send_buf.data() + st.send_offset);
      datav.len = st.send_buf.size() - st.send_offset;
      datavcnt = 1;
    }

    ngtcp2_ssize wdatalen = 0;
    const ngtcp2_ssize n = ngtcp2_conn_writev_stream(st.base.conn, &ps.path, &pi, pkt.data(), pkt.size(), &wdatalen,
                                                     wflags, sid, datavcnt > 0 ? &datav : nullptr, datavcnt, ts);
    if (n < 0) {
      if (n == NGTCP2_ERR_WRITE_MORE) {
        if (wdatalen > 0) {
          st.send_offset += static_cast<std::size_t>(wdatalen);
        }
        continue;
      }
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "DoQ ngtcp2_conn_writev_stream failed"});
    }
    if (wdatalen > 0) {
      st.send_offset += static_cast<std::size_t>(wdatalen);
    }
    if (n == 0) {
      break;
    }
    const ssize_t sent = ::send(st.base.fd, pkt.data(), static_cast<std::size_t>(n), MSG_NOSIGNAL);
    if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
      return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "DoQ UDP send failed"});
    }
  }
  return {};
}

// --- DoH3 (RFC 8484 over HTTP/3) ---

struct Doh3ClientState {
  QuicClientBase base;
  std::span<const std::byte> query;
  std::size_t query_offset{0};
  std::string authority;
  std::string path;
  std::int64_t req_stream_id{-1};
  bool h3_ready{false};
  int status_code{0};
  std::vector<std::byte> response_body;
};

int h3_recv_header_cb(nghttp3_conn * /*conn*/, std::int64_t stream_id, std::int32_t /*token*/,
                      nghttp3_rcbuf *name,  // NOLINT(misc-const-correctness)
                      nghttp3_rcbuf *value, // NOLINT(misc-const-correctness)
                      std::uint8_t /*flags*/, void *user_data, void * /*stream_user_data*/) {
  auto *st = static_cast<Doh3ClientState *>(user_data);
  if (stream_id != st->req_stream_id) {
    return 0;
  }
  const nghttp3_vec nv = nghttp3_rcbuf_get_buf(name);
  const nghttp3_vec vv = nghttp3_rcbuf_get_buf(value);
  const std::string_view key(reinterpret_cast<const char *>(nv.base), nv.len);
  const std::string_view val(reinterpret_cast<const char *>(vv.base), vv.len);
  if (key == ":status" && val == "200") {
    st->status_code = 200;
  }
  return 0;
}

int h3_recv_data_cb(nghttp3_conn * /*conn*/, std::int64_t stream_id, const std::uint8_t *data, std::size_t datalen,
                    void *user_data, void * /*stream_user_data*/) {
  auto *st = static_cast<Doh3ClientState *>(user_data);
  if (stream_id == st->req_stream_id && datalen > 0) {
    if (datalen > kMaxQuicDnsRecvSize || st->response_body.size() > kMaxQuicDnsRecvSize - datalen) {
      st->base.failed = true;
      st->base.done = true;
      return NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    const auto *ptr = reinterpret_cast<const std::byte *>(data);
    st->response_body.insert(st->response_body.end(), ptr, ptr + datalen);
  }
  if (datalen > 0 && st->base.conn != nullptr) {
    ngtcp2_conn_extend_max_stream_offset(st->base.conn, stream_id, datalen);
    ngtcp2_conn_extend_max_offset(st->base.conn, datalen);
  }
  return 0;
}

int h3_end_stream_cb(nghttp3_conn * /*conn*/, std::int64_t stream_id, void *user_data, void * /*stream_user_data*/) {
  auto *st = static_cast<Doh3ClientState *>(user_data);
  if (stream_id == st->req_stream_id) {
    st->base.done = true;
  }
  return 0;
}

int h3_deferred_consume_cb(nghttp3_conn * /*conn*/, std::int64_t stream_id, std::size_t consumed, void *user_data,
                           void * /*stream_user_data*/) {
  const auto *st = static_cast<Doh3ClientState *>(user_data);
  ngtcp2_conn_extend_max_stream_offset(st->base.conn, stream_id, consumed);
  ngtcp2_conn_extend_max_offset(st->base.conn, consumed);
  return 0;
}

nghttp3_ssize h3_read_body_cb(nghttp3_conn * /*conn*/, std::int64_t /*stream_id*/, nghttp3_vec *vec, std::size_t veccnt,
                              std::uint32_t *pflags, void *user_data, void * /*stream_user_data*/) {
  auto *st = static_cast<Doh3ClientState *>(user_data);
  if (veccnt == 0) {
    return 0;
  }
  const std::size_t rem = st->query.size() - st->query_offset;
  if (rem > 0) {
    vec[0].base =
        const_cast<std::uint8_t *>(reinterpret_cast<const std::uint8_t *>(st->query.data() + st->query_offset));
    vec[0].len = rem;
    st->query_offset = st->query.size();
    *pflags |= NGHTTP3_DATA_FLAG_EOF;
    return 1;
  }
  *pflags |= NGHTTP3_DATA_FLAG_EOF;
  return 0;
}

nghttp3_nv make_h3_nv(std::string_view name, std::string_view value) noexcept {
  return nghttp3_nv{
      .name = const_cast<std::uint8_t *>(reinterpret_cast<const std::uint8_t *>(name.data())),
      .value = const_cast<std::uint8_t *>(reinterpret_cast<const std::uint8_t *>(value.data())),
      .namelen = name.size(),
      .valuelen = value.size(),
      .flags = NGHTTP3_NV_FLAG_NONE,
  };
}

[[nodiscard]] Status doh3_setup_http3(Doh3ClientState &st) {
  nghttp3_callbacks h3_cbs{};
  h3_cbs.recv_data = &h3_recv_data_cb;
  h3_cbs.deferred_consume = &h3_deferred_consume_cb;
  h3_cbs.recv_header = &h3_recv_header_cb;
  h3_cbs.end_stream = &h3_end_stream_cb;

  nghttp3_settings h3_settings{};
  nghttp3_settings_default(&h3_settings);

  if (nghttp3_conn_client_new(&st.base.h3_conn, &h3_cbs, &h3_settings, nullptr, &st) != 0) {
    return std::unexpected(
        Error{.code = ErrorCode::Internal, .sys_errno = 0, .message = "nghttp3_conn_client_new failed"});
  }

  std::int64_t ctrl_sid = -1;
  std::int64_t qenc_sid = -1;
  std::int64_t qdec_sid = -1;
  if (ngtcp2_conn_open_uni_stream(st.base.conn, &ctrl_sid, nullptr) != 0 ||
      ngtcp2_conn_open_uni_stream(st.base.conn, &qenc_sid, nullptr) != 0 ||
      ngtcp2_conn_open_uni_stream(st.base.conn, &qdec_sid, nullptr) != 0) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "H3 open_uni_stream failed"});
  }
  if (nghttp3_conn_bind_control_stream(st.base.h3_conn, ctrl_sid) != 0 ||
      nghttp3_conn_bind_qpack_streams(st.base.h3_conn, qenc_sid, qdec_sid) != 0) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "H3 bind streams failed"});
  }

  if (ngtcp2_conn_open_bidi_stream(st.base.conn, &st.req_stream_id, nullptr) != 0) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "H3 open_bidi_stream failed"});
  }

  const std::string content_len = std::to_string(st.query.size());
  const std::array<nghttp3_nv, 7> hdrs = {
      make_h3_nv(":method", "POST"),
      make_h3_nv(":scheme", "https"),
      make_h3_nv(":authority", st.authority),
      make_h3_nv(":path", st.path),
      make_h3_nv("content-type", "application/dns-message"),
      make_h3_nv("accept", "application/dns-message"),
      make_h3_nv("content-length", content_len),
  };

  nghttp3_data_reader dr{};
  dr.read_data = &h3_read_body_cb;

  if (nghttp3_conn_submit_request(st.base.h3_conn, st.req_stream_id, hdrs.data(), hdrs.size(), &dr, nullptr) != 0) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "nghttp3_conn_submit_request failed"});
  }
  st.h3_ready = true;
  return {};
}

int doh3_handshake_completed_cb(ngtcp2_conn * /*conn*/, void *user_data) {
  auto *st = static_cast<Doh3ClientState *>(user_data);
  st->base.handshake_done = true;
  return 0;
}

int doh3_recv_stream_data_cb(ngtcp2_conn *conn, std::uint32_t flags, std::int64_t stream_id, std::uint64_t /*offset*/,
                             const std::uint8_t *data, std::size_t datalen, void *user_data,
                             void * /*stream_user_data*/) {
  const auto *st = static_cast<Doh3ClientState *>(user_data);
  if (st->base.h3_conn == nullptr) {
    return 0;
  }
  const int fin = ((flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0U) ? 1 : 0;
  const nghttp3_ssize nconsumed =
      detail::h3_conn_read_stream(st->base.h3_conn, stream_id, data, datalen, fin, quic_now_ns());
  if (nconsumed < 0) {
    return NGTCP2_ERR_CALLBACK_FAILURE;
  }
  ngtcp2_conn_extend_max_stream_offset(conn, stream_id, static_cast<std::size_t>(nconsumed));
  ngtcp2_conn_extend_max_offset(conn, static_cast<std::size_t>(nconsumed));
  return 0;
}

int doh3_acked_stream_data_cb(ngtcp2_conn * /*conn*/, std::int64_t stream_id, std::uint64_t /*offset*/,
                              std::uint64_t datalen, void *user_data, void * /*stream_user_data*/) {
  const auto *st = static_cast<Doh3ClientState *>(user_data);
  if (st->base.h3_conn != nullptr && nghttp3_conn_add_ack_offset(st->base.h3_conn, stream_id, datalen) != 0) {
    return NGTCP2_ERR_CALLBACK_FAILURE;
  }
  return 0;
}

int doh3_extend_max_stream_data_cb(ngtcp2_conn * /*conn*/, std::int64_t stream_id, std::uint64_t /*max_data*/,
                                   void *user_data, void * /*stream_user_data*/) {
  const auto *st = static_cast<Doh3ClientState *>(user_data);
  if (st->base.h3_conn != nullptr && nghttp3_conn_unblock_stream(st->base.h3_conn, stream_id) != 0) {
    return NGTCP2_ERR_CALLBACK_FAILURE;
  }
  return 0;
}

int doh3_stream_close_cb(ngtcp2_conn * /*conn*/, std::uint32_t /*flags*/, std::int64_t stream_id,
                         std::uint64_t app_error_code, void *user_data, void * /*stream_user_data*/) {
  const auto *st = static_cast<Doh3ClientState *>(user_data);
  if (st->base.h3_conn != nullptr) {
    (void)nghttp3_conn_close_stream(st->base.h3_conn, stream_id, app_error_code);
  }
  return 0;
}

[[nodiscard]] bool handle_doh3_blocked(const Doh3ClientState &st, std::int64_t sid) {
  if (ngtcp2_conn_get_max_data_left(st.base.conn) == 0 || sid < 0 || st.base.h3_conn == nullptr) {
    return false;
  }
  nghttp3_conn_block_stream(st.base.h3_conn, sid);
  return true;
}

[[nodiscard]] Status doh3_flush_packets(Doh3ClientState &st) {
  if (st.base.handshake_done && !st.h3_ready) {
    if (const auto setup_st = doh3_setup_http3(st); !setup_st) {
      return setup_st;
    }
  }

  std::array<std::uint8_t, kMaxQuicUdpPayload> pkt{};
  ngtcp2_path_storage ps{};
  ngtcp2_pkt_info pi{};
  const ngtcp2_tstamp ts = quic_now_ns();

  while (true) {
    ngtcp2_path_storage_zero(&ps);
    std::int64_t sid = -1;
    int fin = 0;
    std::array<nghttp3_vec, 8> vec{};
    nghttp3_ssize sveccnt = 0;

    if (st.base.h3_conn != nullptr) {
      sveccnt = nghttp3_conn_writev_stream(st.base.h3_conn, &sid, &fin, vec.data(), vec.size());
      if (sveccnt < 0) {
        return std::unexpected(
            Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "nghttp3_conn_writev_stream failed"});
      }
    }

    std::uint32_t wflags = NGTCP2_WRITE_STREAM_FLAG_NONE;
    if (fin != 0) {
      wflags |= NGTCP2_WRITE_STREAM_FLAG_FIN;
    }
    if (sid >= 0) {
      wflags |= NGTCP2_WRITE_STREAM_FLAG_MORE;
    }

    ngtcp2_ssize wdatalen = 0;
    const ngtcp2_ssize n = ngtcp2_conn_writev_stream(st.base.conn, &ps.path, &pi, pkt.data(), pkt.size(), &wdatalen,
                                                     wflags, sid, reinterpret_cast<const ngtcp2_vec *>(vec.data()),
                                                     static_cast<std::size_t>(sveccnt), ts);
    if (n < 0) {
      if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED) {
        if (handle_doh3_blocked(st, sid)) {
          continue;
        }
        break;
      }
      if (n == NGTCP2_ERR_WRITE_MORE) {
        if (sid >= 0 && st.base.h3_conn != nullptr && wdatalen >= 0) {
          (void)nghttp3_conn_add_write_offset(st.base.h3_conn, sid, static_cast<std::size_t>(wdatalen));
        }
        continue;
      }
      return std::unexpected(
          Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "DoH3 ngtcp2_conn_writev_stream failed"});
    }

    if (sid >= 0 && st.base.h3_conn != nullptr && wdatalen >= 0) {
      (void)nghttp3_conn_add_write_offset(st.base.h3_conn, sid, static_cast<std::size_t>(wdatalen));
    }
    if (n == 0) {
      break;
    }
    const ssize_t sent = ::send(st.base.fd, pkt.data(), static_cast<std::size_t>(n), MSG_NOSIGNAL);
    if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
      return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = errno, .message = "DoH3 UDP send failed"});
    }
  }
  return {};
}

} // namespace NXDROP_TU
} // namespace

namespace detail {

Result<std::vector<std::byte>> exchange_doq(const UpstreamEndpoint &endpoint, std::span<const std::byte> query_wire,
                                            std::uint16_t expected_id, int timeout_ms) {
  if (query_wire.size() > 65535U) {
    return std::unexpected(
        Error{.code = ErrorCode::InvalidArgument, .sys_errno = 0, .message = "DoQ query exceeds 65535 bytes"});
  }

  NXDROP_TU::DoqClientState st;
  st.send_buf.resize(2 + query_wire.size());
  st.send_buf[0] = static_cast<std::byte>((query_wire.size() >> 8U) & 0xFFU);
  st.send_buf[1] = static_cast<std::byte>(query_wire.size() & 0xFFU);
  std::memcpy(st.send_buf.data() + 2, query_wire.data(), query_wire.size());

  ngtcp2_callbacks cbs{};
  cbs.client_initial = &ngtcp2_crypto_client_initial_cb;
  cbs.recv_crypto_data = &ngtcp2_crypto_recv_crypto_data_cb;
  cbs.recv_retry = &ngtcp2_crypto_recv_retry_cb;
  cbs.handshake_completed = &NXDROP_TU::doq_handshake_completed_cb;
  cbs.encrypt = &ngtcp2_crypto_encrypt_cb;
  cbs.decrypt = &ngtcp2_crypto_decrypt_cb;
  cbs.hp_mask = &ngtcp2_crypto_hp_mask_cb;
  cbs.recv_stream_data = &NXDROP_TU::doq_recv_stream_data_cb;
  cbs.rand = &NXDROP_TU::quic_rand_cb;
  cbs.get_new_connection_id = &NXDROP_TU::quic_get_new_cid_cb;
  cbs.update_key = &ngtcp2_crypto_update_key_cb;
  cbs.delete_crypto_aead_ctx = &ngtcp2_crypto_delete_crypto_aead_ctx_cb;
  cbs.delete_crypto_cipher_ctx = &ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
  cbs.get_path_challenge_data = &ngtcp2_crypto_get_path_challenge_data_cb;
  cbs.version_negotiation = &ngtcp2_crypto_version_negotiation_cb;

  static constexpr std::array<unsigned char, 4> kAlpnDoq = {3, 'd', 'o', 'q'};
  if (const auto init_st = NXDROP_TU::init_quic_client_base(st.base, endpoint, kAlpnDoq, cbs, &st); !init_st) {
    return std::unexpected(init_st.error());
  }

  const auto deadline = NXDROP_TU::Clock::now() + std::chrono::milliseconds(timeout_ms);
  while (!st.base.done) {
    if (const auto flush_st = NXDROP_TU::doq_flush_packets(st); !flush_st) {
      return std::unexpected(flush_st.error());
    }
    if (st.base.done) {
      break;
    }
    if (const auto read_st = NXDROP_TU::poll_and_read_quic(st.base, deadline); !read_st) {
      return std::unexpected(read_st.error());
    }
  }
  NXDROP_TU::send_quic_close_best_effort(st.base);

  if (st.base.failed) {
    return std::unexpected(
        Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "DoQ response exceeds max DNS size"});
  }
  if (st.recv_buf.size() < 2 + kDnsHeaderSize) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "truncated DoQ response"});
  }
  const std::size_t resp_len = (static_cast<std::size_t>(std::to_integer<std::uint8_t>(st.recv_buf[0])) << 8U) |
                               static_cast<std::size_t>(std::to_integer<std::uint8_t>(st.recv_buf[1]));
  if (st.recv_buf.size() < 2 + resp_len) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "incomplete DoQ frame"});
  }

  std::vector<std::byte> resp(st.recv_buf.begin() + 2, st.recv_buf.begin() + 2 + static_cast<std::ptrdiff_t>(resp_len));
  DnsHeader hdr{};
  if (!parse_dns_header(resp, hdr) || hdr.id != expected_id) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "DoQ DNS header or TXID mismatch"});
  }
  return resp;
}

Result<std::vector<std::byte>> exchange_doh3(const UpstreamEndpoint &endpoint, std::span<const std::byte> query_wire,
                                             std::uint16_t expected_id, int timeout_ms) {
  NXDROP_TU::Doh3ClientState st;
  st.query = query_wire;
  st.authority = endpoint.host.empty() ? std::string("localhost") : endpoint.host;
  st.path = endpoint.path.empty() ? std::string("/dns-query") : endpoint.path;

  ngtcp2_callbacks cbs{};
  cbs.client_initial = &ngtcp2_crypto_client_initial_cb;
  cbs.recv_crypto_data = &ngtcp2_crypto_recv_crypto_data_cb;
  cbs.recv_retry = &ngtcp2_crypto_recv_retry_cb;
  cbs.handshake_completed = &NXDROP_TU::doh3_handshake_completed_cb;
  cbs.encrypt = &ngtcp2_crypto_encrypt_cb;
  cbs.decrypt = &ngtcp2_crypto_decrypt_cb;
  cbs.hp_mask = &ngtcp2_crypto_hp_mask_cb;
  cbs.recv_stream_data = &NXDROP_TU::doh3_recv_stream_data_cb;
  cbs.acked_stream_data_offset = &NXDROP_TU::doh3_acked_stream_data_cb;
  cbs.extend_max_stream_data = &NXDROP_TU::doh3_extend_max_stream_data_cb;
  cbs.stream_close = &NXDROP_TU::doh3_stream_close_cb;
  cbs.rand = &NXDROP_TU::quic_rand_cb;
  cbs.get_new_connection_id = &NXDROP_TU::quic_get_new_cid_cb;
  cbs.update_key = &ngtcp2_crypto_update_key_cb;
  cbs.delete_crypto_aead_ctx = &ngtcp2_crypto_delete_crypto_aead_ctx_cb;
  cbs.delete_crypto_cipher_ctx = &ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
  cbs.get_path_challenge_data = &ngtcp2_crypto_get_path_challenge_data_cb;
  cbs.version_negotiation = &ngtcp2_crypto_version_negotiation_cb;

  static constexpr std::array<unsigned char, 3> kAlpnH3 = {2, 'h', '3'};
  if (const auto init_st = NXDROP_TU::init_quic_client_base(st.base, endpoint, kAlpnH3, cbs, &st); !init_st) {
    return std::unexpected(init_st.error());
  }

  const auto deadline = NXDROP_TU::Clock::now() + std::chrono::milliseconds(timeout_ms);
  while (!st.base.done) {
    if (const auto flush_st = NXDROP_TU::doh3_flush_packets(st); !flush_st) {
      return std::unexpected(flush_st.error());
    }
    if (st.base.done) {
      break;
    }
    if (const auto read_st = NXDROP_TU::poll_and_read_quic(st.base, deadline); !read_st) {
      return std::unexpected(read_st.error());
    }
  }
  NXDROP_TU::send_quic_close_best_effort(st.base);

  if (st.base.failed) {
    return std::unexpected(
        Error{.code = ErrorCode::ResourceExhausted, .sys_errno = 0, .message = "DoH3 response exceeds max DNS size"});
  }
  if (st.status_code != 200) {
    return std::unexpected(Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "DoH3 non-200 HTTP status"});
  }
  DnsHeader hdr{};
  if (!parse_dns_header(st.response_body, hdr) || hdr.id != expected_id) {
    return std::unexpected(
        Error{.code = ErrorCode::IoError, .sys_errno = 0, .message = "DoH3 DNS header or TXID mismatch"});
  }
  return std::move(st.response_body);
}

} // namespace detail
} // namespace nxdrop
