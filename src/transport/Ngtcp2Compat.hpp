// SPDX-License-Identifier: BSD-3-Clause

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <nghttp3/nghttp3.h>
#include <nghttp3/version.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <ngtcp2/version.h>

namespace nxdrop::detail {

#if NGTCP2_VERSION_NUM >= 0x011700
[[nodiscard]] inline ngtcp2_tstamp quic_conn_expiry(const ngtcp2_conn *conn) noexcept {
  return ngtcp2_conn_get_expiry2(conn);
}
#else
[[nodiscard]] inline ngtcp2_tstamp quic_conn_expiry(ngtcp2_conn *conn) noexcept { return ngtcp2_conn_get_expiry(conn); }
#endif

[[nodiscard]] inline nghttp3_ssize h3_conn_read_stream(nghttp3_conn *conn, std::int64_t stream_id,
                                                       const std::uint8_t *src, std::size_t srclen, int fin,
                                                       std::uint64_t ts) noexcept {
#if NGHTTP3_VERSION_NUM >= 0x010c00
  return nghttp3_conn_read_stream2(conn, stream_id, src, srclen, fin, ts);
#else
  (void)ts;
  return nghttp3_conn_read_stream(conn, stream_id, src, srclen, fin);
#endif
}

inline void register_quic_crypto_cleanup() noexcept {
#if NGTCP2_VERSION_NUM >= 0x011800
  (void)std::atexit(&ngtcp2_crypto_ossl_free);
#endif
}

} // namespace nxdrop::detail
