include $(TOPDIR)/rules.mk
PKG_NAME:=homegate-atomic
PKG_VERSION:=1.0.0
PKG_RELEASE:=1
PKG_LICENSE:=MIT
PKG_LICENSE_FILES:=LICENSE
include $(INCLUDE_DIR)/package.mk

define Package/homegate-atomic
  SECTION:=net
  CATEGORY:=Network
  TITLE:=HomeGate private atomic ACME account publisher
  DEPENDS:=+libc
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(CP) ./src/rename.c ./LICENSE $(PKG_BUILD_DIR)/
endef

define Build/Compile
	$(TARGET_CC) $(TARGET_CPPFLAGS) $(TARGET_CFLAGS) -std=c11 -Wall -Wextra -Werror -o $(PKG_BUILD_DIR)/rename $(PKG_BUILD_DIR)/rename.c $(TARGET_LDFLAGS)
endef

define Package/homegate-atomic/install
	$(INSTALL_DIR) $(1)/usr/libexec/homegate-atomic
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/rename $(1)/usr/libexec/homegate-atomic/rename
	$(INSTALL_DIR) $(1)/usr/share/licenses/homegate-atomic
	$(INSTALL_DATA) ./LICENSE $(1)/usr/share/licenses/homegate-atomic/LICENSE
endef

define Build/InstallDev
	$(call Package/homegate-atomic/install,$(1))
endef

$(eval $(call BuildPackage,homegate-atomic))
