include $(TOPDIR)/rules.mk

PKG_NAME:=slowdns
PKG_VERSION:=0.1.0
PKG_RELEASE:=2

include $(INCLUDE_DIR)/package.mk

define Package/slowdns
  SECTION:=net
  CATEGORY:=Network
  TITLE:=SlowDNS C client (HTTP Custom AUTO/QTYPE)
  DEPENDS:=+libopenssl
endef

define Package/slowdns/description
  Experimental C implementation of the SlowDNS client using HTTP Custom AUTO/QTYPE,
  KCP, Noise NK and smux v2. It is selected explicitly by Passwall-SSH UCI.
endef

define Build/Prepare
	mkdir -p $(PKG_BUILD_DIR)/src $(PKG_BUILD_DIR)/include $(PKG_BUILD_DIR)/vendor/kcp
	$(CP) ./src/. $(PKG_BUILD_DIR)/src/
	$(CP) ./include/. $(PKG_BUILD_DIR)/include/
	$(CP) ./vendor/kcp/. $(PKG_BUILD_DIR)/vendor/kcp/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) \
		-std=c11 -Wall -Wextra -Wpedantic -Wno-unused-parameter -Werror \
		-I$(PKG_BUILD_DIR)/include -I$(PKG_BUILD_DIR)/vendor/kcp \
		$(PKG_BUILD_DIR)/src/main.c \
		$(PKG_BUILD_DIR)/src/httpcustom.c \
		$(PKG_BUILD_DIR)/src/httpcustom_udp.c \
		$(PKG_BUILD_DIR)/src/kcp_tunnel.c \
		$(PKG_BUILD_DIR)/src/blake2s.c \
		$(PKG_BUILD_DIR)/src/noise.c \
		$(PKG_BUILD_DIR)/src/noise_kcp.c \
		$(PKG_BUILD_DIR)/src/smux_session.c \
		$(PKG_BUILD_DIR)/src/smux_v2.c \
		$(PKG_BUILD_DIR)/vendor/kcp/ikcp.c \
		$(TARGET_LDFLAGS) -lcrypto -lpthread \
		-o $(PKG_BUILD_DIR)/slowdns
endef

define Package/slowdns/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/slowdns $(1)/usr/bin/slowdns
endef

$(eval $(call BuildPackage,slowdns))
