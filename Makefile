ARCHS = arm64e
TARGET = iphone:clang:latest:15.0
THEOS_PACKAGE_SCHEME = rootless

include $(THEOS)/makefiles/common.mk

APPLICATION_NAME = KexProofV5

KexProofV5_FILES = $(wildcard Sources/*.m)
KexProofV5_FRAMEWORKS = UIKit Foundation CoreFoundation QuartzCore Security IOSurface CoreGraphics AVFoundation AudioToolbox Intents
KexProofV5_LDFLAGS = -lz
KexProofV5_CFLAGS = -fobjc-arc -O2 -Wall -Wextra -Wno-error -Wno-deprecated-declarations -ISources
KexProofV5_INSTALL_PATH = /Applications
KexProofV5_RESOURCE_DIRS = Resources
KexProofV5_CODESIGN_FLAGS = -SResources/entitlements.plist

include $(THEOS_MAKE_PATH)/application.mk
