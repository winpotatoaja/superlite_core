include $(TOPDIR)/rules.mk

PKG_NAME:=udp-custom
PKG_VERSION:=0.1.0
PKG_RELEASE:=6
PKG_LICENSE:=MIT
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)

include $(INCLUDE_DIR)/package.mk

define Package/udp-custom
  SECTION:=net
  CATEGORY:=Network
  TITLE:=UDP Custom native C SOCKS5 client
  DEPENDS:=+libgnutls +libopenssl
endef

define Package/udp-custom/description
Experimental native C Hysteria UDP Custom client with a local SOCKS5 TCP
CONNECT and UDP ASSOCIATE frontend. The ngtcp2 GnuTLS runtime libraries are
bundled in this package; GnuTLS and OpenSSL are provided by OpenWrt packages.
endef

define Package/udp-custom/conffiles
/etc/udp-custom.conf
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
endef

define Build/Configure
endef

define Build/Compile
endef

define Package/udp-custom/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/usr/lib $(1)/etc
	$(INSTALL_CONF) $(CURDIR)/files/udp-custom.conf $(1)/etc/udp-custom.conf
	$(INSTALL_BIN) $(CURDIR)/files/udp-custom $(1)/usr/bin/udp-custom
	$(CP) $(CURDIR)/files/libngtcp2.so* $(1)/usr/lib/
	$(CP) $(CURDIR)/files/libngtcp2_crypto_gnutls.so* $(1)/usr/lib/
endef

$(eval $(call BuildPackage,udp-custom))
