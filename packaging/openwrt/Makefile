include $(TOPDIR)/rules.mk

PKG_NAME:=nxdrop
PKG_VERSION:=0.1.0
PKG_RELEASE:=1

PKG_SOURCE_PROTO:=git
PKG_SOURCE_URL:=https://github.com/example/nxdrop.git
PKG_SOURCE_VERSION:=HEAD

PKG_LICENSE:=MIT
PKG_MAINTAINER:=nxdrop contributors

PKG_BUILD_PARALLEL:=1
CMAKE_INSTALL:=1

include $(INCLUDE_DIR)/package.mk
include $(INCLUDE_DIR)/cmake.mk

define Package/nxdrop
  SECTION:=net
  CATEGORY:=Network
  SUBMENU:=IP Addresses and Names
  TITLE:=High-performance C++23 DNS ad and threat blocker
  URL:=https://github.com/example/nxdrop
  DEPENDS:=+libstdcpp +libpcre2 +libopenssl +libnghttp2 +libnghttp3 +libngtcp2
endef

define Package/nxdrop/description
  nxdrop is a multi-threaded C++23 forwarding DNS proxy with AdGuard DNS
  rule syntax, encrypted transports (DoT, DoH, DoH3, DoQ), on-device rule
  compilation, and an embedded web UI designed for OpenWrt routers.
endef

define Package/nxdrop/conffiles
/etc/nxdrop/config.toml
endef

# Set -DNXDROP_GLOBAL_ALLOCATOR=mimalloc to link mimalloc-static for non-sanitizer builds.
CMAKE_OPTIONS += \
	-DCMAKE_BUILD_TYPE=Release \
	-DNXDROP_BUILD_TESTS=OFF \
	-DNXDROP_GLOBAL_ALLOCATOR=system

define Package/nxdrop/install
	$(INSTALL_DIR) $(1)/usr/sbin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/bin/nxdrop $(1)/usr/sbin/nxdrop
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_BIN) ./files/nxdrop.init $(1)/etc/init.d/nxdrop
	$(INSTALL_DIR) $(1)/etc/nxdrop
	$(INSTALL_CONF) ./files/config.toml.example $(1)/etc/nxdrop/config.toml
endef

$(eval $(call BuildPackage,nxdrop))
