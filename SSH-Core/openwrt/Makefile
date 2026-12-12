include $(TOPDIR)/rules.mk

PKG_NAME:=passwall-ssh-core
PKG_VERSION:=1.0.1
PKG_RELEASE:=7

PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)
PKG_BUILD_PARALLEL:=1

include $(INCLUDE_DIR)/package.mk

CORE_ARCH_CPPFLAGS:=
CORE_ARCH_LDLIBS:=
ifneq ($(filter mips_24kc mipsel_24kc mips mipsel,$(ARCH_PACKAGES) $(CONFIG_ARCH) $(ARCH)),)
  CORE_ARCH_CPPFLAGS+=-DSSH_CORE_MIPSEL_24KC=1
  CORE_ARCH_LDLIBS+=-latomic
endif

define Package/passwall-ssh-core
  SECTION:=net
  CATEGORY:=Network
  TITLE:=Single-session non-blocking libssh2 SOCKS5 relay core
  DEPENDS:=+libopenssl +zlib +(mips||mipsel):libatomic
endef

define Package/passwall-ssh-core/description
 A non-blocking libssh2 SSH relay that multiplexes local SOCKS5 clients
 over a single SSH session, with a dedicated TLS engine and bounded I/O workers.
 Also includes a local SOCKS5 adapter that transports UDP ASSOCIATE through
 the server UDPGW protocol using the existing SSH SOCKS5 CONNECT tunnel.
endef

define Build/Prepare
	test -s ./src/ssh-core.c
	test -s ./src/udpgw_proxy.c
	test -s ./src/client_capacity.h
	test -s ./src/chacha_runtime_config.h
	test -s ./src/client_event_token.h
	test -s ./src/client_lifetime.c
	test -s ./src/client_lifetime.h
	test -s ./src/io_worker_completion_tracker.c
	test -s ./src/io_worker_completion_tracker.h
	test -s ./src/io_worker_pool.c
	test -s ./src/io_worker_pool.h
	test -s ./src/libssh2_diag.h
	test -s ./src/spsc_rb.h
	test -s ./src/tls_engine.c
	test -s ./src/tls_engine.h
	mkdir -p $(PKG_BUILD_DIR)/src
	$(CP) ./src/* $(PKG_BUILD_DIR)/src/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CPPFLAGS) -I$(PKG_BUILD_DIR)/src $(CORE_ARCH_CPPFLAGS) $(TARGET_CFLAGS) -std=gnu11 -pthread \
		-Wall -Wextra \
		-o $(PKG_BUILD_DIR)/passwall-ssh-core \
		$(PKG_BUILD_DIR)/src/ssh-core.c $(PKG_BUILD_DIR)/src/tls_engine.c \
		$(PKG_BUILD_DIR)/src/io_worker_pool.c $(PKG_BUILD_DIR)/src/client_lifetime.c \
		$(PKG_BUILD_DIR)/src/io_worker_completion_tracker.c \
		-L$(STAGING_DIR)/usr/lib $(TARGET_LDFLAGS) \
		-Wl,-rpath-link,$(STAGING_DIR)/usr/lib \
		-Wl,-rpath,/usr/lib/passwall-ssh \
		-pthread -Wl,--as-needed -lssh2 -lssl -lcrypto $(CORE_ARCH_LDLIBS)
	test -x $(PKG_BUILD_DIR)/passwall-ssh-core
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) -std=gnu11 -pthread -Wall -Wextra \
		-o $(PKG_BUILD_DIR)/passwall-ssh-udpgw-proxy $(PKG_BUILD_DIR)/src/udpgw_proxy.c -pthread
	test -x $(PKG_BUILD_DIR)/passwall-ssh-udpgw-proxy
endef

define Package/passwall-ssh-core/install
	$(INSTALL_DIR) $(1)/usr/bin
	$(INSTALL_DIR) $(1)/usr/lib/passwall-ssh
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/passwall-ssh-core $(1)/usr/bin/passwall-ssh-core
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/passwall-ssh-udpgw-proxy $(1)/usr/bin/passwall-ssh-udpgw-proxy
	# Keep the patched libssh2 private to this core; the executable RUNPATH points here.
	test -e $(STAGING_DIR)/usr/lib/libssh2.so.1
	$(CP) $(STAGING_DIR)/usr/lib/libssh2.so.1* $(1)/usr/lib/passwall-ssh/
	test -e $(1)/usr/lib/passwall-ssh/libssh2.so.1
endef

$(eval $(call BuildPackage,passwall-ssh-core))
