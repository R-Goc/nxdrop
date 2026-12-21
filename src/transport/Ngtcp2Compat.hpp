#pragma once

#include <cstdlib>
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

inline void register_quic_crypto_cleanup() noexcept {
#if NGTCP2_VERSION_NUM >= 0x011800
  (void)std::atexit(&ngtcp2_crypto_ossl_free);
#endif
}

} // namespace nxdrop::detail
