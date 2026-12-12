include $(TOPDIR)/rules.mk

PKG_NAME:=passwall-ssh
PKG_VERSION:=7.3.1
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
 Uses the official OpenWrt HEV SOCKS5 Tunnel package as the shared TUN frontend.
 SSH-Core handles UDP ASSOCIATE through its integrated shared-channel UDPGW bridge.
 UDP Custom handles UDP ASSOCIATE directly through its own QUIC SOCKS5 backend.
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

define Package/passwall-ssh/postinst
#!/bin/sh
	if [ -z "$${IPKG_INSTROOT}" ]; then
		for svc in hev-socks5-tunnel smartdns; do
			if [ -x "/etc/init.d/$${svc}" ]; then
				/etc/init.d/"$${svc}" disable >/dev/null 2>&1 || true
				/etc/init.d/"$${svc}" stop >/dev/null 2>&1 || true
			fi
		done

		if [ -f /etc/config/hev-socks5-tunnel ]; then
			uci -q set hev-socks5-tunnel.config.enabled='0' >/dev/null 2>&1 || \
				uci -q set hev-socks5-tunnel.@hev-socks5-tunnel[0].enabled='0' >/dev/null 2>&1 || true
			uci -q commit hev-socks5-tunnel >/dev/null 2>&1 || true
		fi

		if [ -f /etc/config/smartdns ]; then
			uci -q set smartdns.@smartdns[0].enabled='0' >/dev/null 2>&1 || \
				uci -q set smartdns.@global[0].enabled='0' >/dev/null 2>&1 || true
			uci -q commit smartdns >/dev/null 2>&1 || true
		fi
	else
		for svc in hev-socks5-tunnel smartdns; do
			if [ -x "$${IPKG_INSTROOT}/etc/init.d/$${svc}" ]; then
				/bin/sh "$${IPKG_INSTROOT}/etc/rc.common" "$${IPKG_INSTROOT}/etc/init.d/$${svc}" disable >/dev/null 2>&1 || true
			fi
		done
	fi
true
endef

$(eval $(call BuildPackage,passwall-ssh))
