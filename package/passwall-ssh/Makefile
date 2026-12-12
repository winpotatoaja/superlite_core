include $(TOPDIR)/rules.mk

PKG_NAME:=passwall-ssh
PKG_VERSION:=7.1.0
PKG_MAINTAINER:=avidemx
PKG_LICENSE:=MIT

include $(INCLUDE_DIR)/package.mk

define Package/passwall-ssh
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Passwall-SSH LuCI application with SSH, SlowDNS and UDP Custom
  DEPENDS:=+hev-socks5-tunnel +smartdns +libopenssl +libgnutls +zlib +ca-bundle +curl +resolveip +kmod-tun +ip-full +luci-compat +(mips||mipsel):libatomic
endef

define Package/passwall-ssh/description
 LuCI application with SSH, SlowDNS and UDP Custom transport.
 Uses the official OpenWrt HEV SOCKS5 Tunnel package for TCP and UDP routing.
 A Tomato-style local SOCKS5 adapter forwards UDP ASSOCIATE through the existing
 SSH-Core SOCKS5 CONNECT session to the server UDPGW endpoint. BadVPN is not
 used in regular SSH mode; it remains available for UDP Custom mode.
 Uses the official OpenWrt SmartDNS package for DNS forwarding. UDP Custom binaries and ngtcp2 GnuTLS libraries are bundled for supported
 OpenWrt 24.10 and 25.12 architectures. GnuTLS and OpenSSL remain normal
 OpenWrt runtime dependencies.
endef

define Package/passwall-ssh/conffiles
/etc/config/passwall-ssh
endef

define Build/Compile
endef

define Package/passwall-ssh/install
	$(INSTALL_DIR) $(1)/etc/config
	$(INSTALL_DIR) $(1)/etc/init.d
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/controller
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/model/cbi/passwall-ssh
	$(INSTALL_DIR) $(1)/usr/share/passwall-ssh
	$(CP) ./files/* $(1)/
	[ ! -d $(1)/usr/bin ] || chmod 0755 $(1)/usr/bin/*
	chmod 0755 $(1)/etc/init.d/passwall-ssh
	chmod 0755 $(1)/usr/share/passwall-ssh/*.sh
endef

$(eval $(call BuildPackage,passwall-ssh))
