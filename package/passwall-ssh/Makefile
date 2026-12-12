include $(TOPDIR)/rules.mk

PKG_NAME:=passwall-ssh
PKG_VERSION:=7.1.0
PKG_MAINTAINER:=avidemx
PKG_LICENSE:=MIT

include $(INCLUDE_DIR)/package.mk

PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)

define Package/passwall-ssh
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Passwall-SSH LuCI application with SSH, SlowDNS and UDP Custom
  DEPENDS:=+hev-socks5-tunnel +smartdns +libopenssl +libgnutls +zlib +ca-bundle +curl +resolveip +kmod-tun +ip-full +luci-compat +(mips||mipsel):libatomic
endef

define Package/passwall-ssh/description
 LuCI application with SSH, SlowDNS and UDP Custom transport.
 Uses the official OpenWrt HEV SOCKS5 Tunnel package for TCP SSH routing.
 BadVPN handles UDP through the server UDPGW endpoint, carried over the existing
 SSH-Core SOCKS5 CONNECT session by a small local TCP bridge.
 Uses the official OpenWrt SmartDNS package for DNS forwarding.
 BadVPN also remains used for UDP Custom mode. UDP Custom binaries and ngtcp2 GnuTLS libraries are bundled for supported
 OpenWrt 24.10 and 25.12 architectures. GnuTLS and OpenSSL remain normal
 OpenWrt runtime dependencies.
endef

define Package/passwall-ssh/conffiles
/etc/config/passwall-ssh
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)
	$(CP) ./src/passwall-ssh-udpgw-forward.c $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) -O2 -Wall -Wextra -std=c11 \
		-o $(PKG_BUILD_DIR)/passwall-ssh-udpgw-forward \
		$(PKG_BUILD_DIR)/passwall-ssh-udpgw-forward.c $(TARGET_LDFLAGS)
endef

define Package/passwall-ssh/install
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/passwall-ssh-udpgw-forward $(1)/usr/bin/passwall-ssh-udpgw-forward
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/controller
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/model/cbi/passwall-ssh
	$(INSTALL_DIR) $(1)/usr/share/passwall-ssh
	$(CP) ./files/* $(1)/
	[ ! -d $(1)/usr/bin ] || chmod 0755 $(1)/usr/bin/*
	chmod 0755 $(1)/etc/init.d/passwall-ssh
	chmod 0755 $(1)/usr/share/passwall-ssh/*.sh
endef

$(eval $(call BuildPackage,passwall-ssh))
