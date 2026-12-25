# SPDX-License-Identifier: BSD-3-Clause
include $(TOPDIR)/rules.mk

PKG_NAME:=nxdrop
PKG_VERSION:=0.2.0
PKG_RELEASE:=1

PKG_SOURCE_PROTO:=git
PKG_SOURCE_URL:=https://github.com/R-Goc/nxdrop.git
PKG_SOURCE_VERSION:=HEAD

PKG_LICENSE:=BSD-3-Clause
PKG_LICENSE_FILES:=LICENSE
PKG_MAINTAINER:=nxdrop contributors

PKG_BUILD_PARALLEL:=1
CMAKE_INSTALL:=1

PKG_ASLR_PIE_REGULAR:=1
PKG_SSP:=1
PKG_FORTIFY_SOURCE:=1
PKG_RELRO:=1
PKG_CHECK_FORMAT_SECURITY:=1

include $(INCLUDE_DIR)/package.mk
include $(INCLUDE_DIR)/cmake.mk

define Package/nxdrop
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=IP Addresses and Names
  TITLE:=High-performance C++23 DNS ad and threat blocker
  URL:=https://github.com/R-Goc/nxdrop
  DEPENDS:=+libstdcpp +libpcre2 +libopenssl +libzstd +libnghttp2 +libnghttp3 +libngtcp2 +procd-ujail
  USERID:=nxdrop:nxdrop
endef

define Package/nxdrop/description
  nxdrop is a multi-threaded C++23 forwarding DNS proxy with AdGuard DNS
  rule syntax, encrypted transports (DoT, DoH, DoH3, DoQ), on-device rule
  compilation, and an embedded web UI designed for OpenWrt routers.
endef

define Package/nxdrop/conffiles
/etc/nxdrop/config.toml
endef

# Requires OpenWrt 25.12+ with OpenSSL 3.5+ for ngtcp2_crypto_ossl QUIC TLS support.
# When building offline with vendored header-only deps (tomlplusplus, cpp-httplib),
# also pass -DFETCHCONTENT_FULLY_DISCONNECTED=ON (and corresponding source dirs or preinstalled CMake packages).
# Set -DNXDROP_GLOBAL_ALLOCATOR=mimalloc to link mimalloc-static for non-sanitizer builds.
CMAKE_OPTIONS += \
	-DCMAKE_BUILD_TYPE=Release \
	-DNXDROP_BUILD_TESTS=OFF \
	-DNXDROP_GLOBAL_ALLOCATOR=system \
	-DNXDROP_ENABLE_LTO=ON \
	-DNXDROP_ENABLE_HARDENING=ON \
	-DNXDROP_SELF_UPDATE_TARGET=

define Package/nxdrop/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_INSTALL_DIR)/usr/bin/nxdrop $(1)/usr/sbin/nxdrop
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/nxdrop.init $(1)/etc/init.d/nxdrop
	$(INSTALL_DIR) $(1)/etc/capabilities
	$(INSTALL_DATA) ./files/nxdrop.capabilities.json $(1)/etc/capabilities/nxdrop.json
	$(INSTALL_DIR) $(1)/etc/nxdrop
	$(INSTALL_DIR) $(1)/etc/nxdrop/lists
	$(INSTALL_CONF) ./files/config.toml.example $(1)/etc/nxdrop/config.toml
	$(INSTALL_DIR) $(1)/var/lib/nxdrop
endef

$(eval $(call BuildPackage,nxdrop))
