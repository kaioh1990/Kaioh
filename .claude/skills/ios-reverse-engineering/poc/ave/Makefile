# CVE-2026-112611 Full Exploit Chain
# Educational jailbreak research — for testing on devices you own
#
# Build options:
#   make ios      — Cross-compile for iOS arm64 (requires Theos or iOS SDK)
#   make mac      — Build for macOS (testing/simulation only)
#   make clean    — Remove build artifacts
#
# On-device deployment:
#   1. Build with 'make ios'
#   2. Sign with ldid: ldid -S ave_full_chain
#   3. Deploy via SSH: scp ave_full_chain root@<device>:/var/jb/tmp/
#   4. Run: /var/jb/tmp/ave_full_chain <round_number>
#
# Or use Theos to build an iOS app wrapper (see ios-app/ directory)

# Detect build environment
UNAME := $(shell uname -s)
ARCH := $(shell uname -m)

# Common flags
COMMON_CFLAGS = -Wall -Wextra -Wno-unused-parameter -Wno-unused-function
COMMON_CFLAGS += -g -O1
COMMON_CFLAGS += -DTARGET_OS_IPHONE=1

# Source
SRC = ave_full_chain.c

# iOS cross-compilation (requires iOS SDK or Theos)
IOS_SDK ?= $(shell xcrun --sdk iphoneos --show-sdk-path 2>/dev/null)
IOS_CC = xcrun -sdk iphoneos clang
IOS_ARCH = -arch arm64
IOS_MIN_VERSION = -miphoneos-version-min=16.0
IOS_FRAMEWORKS = -framework CoreFoundation -framework CoreGraphics -framework IOKit
IOS_FRAMEWORKS += -framework IOSurface -framework Security -framework MobileCoreServices
IOS_LDFLAGS = -lsqlite3

# Theos alternative (if xcrun not available)
THEOS ?= $(THEOS)
ifdef THEOS
  IOS_CC = $(THEOS)/toolchain/linux/iphone/bin/clang
  IOS_SDK = $(THEOS)/sdks/iPhoneOS16.5.sdk
endif

# macOS build (for testing logic, not exploits)
MAC_CC = clang
MAC_CFLAGS = $(COMMON_CFLAGS) -DSIMULATION_MODE=1
MAC_FRAMEWORKS = -framework CoreFoundation -framework CoreGraphics -framework IOKit
MAC_FRAMEWORKS += -framework Security

# Targets
.PHONY: all ios mac clean help

all: help

help:
	@echo "CVE-2026-112611 Full Exploit Chain Builder"
	@echo ""
	@echo "Targets:"
	@echo "  make ios    — Build for iOS arm64 (requires SDK)"
	@echo "  make mac    — Build for macOS (simulation only)"
	@echo "  make clean  — Remove build artifacts"
	@echo ""
	@echo "Usage: ./ave_full_chain <round_number>"
	@echo "  999  — Full diagnostic suite"
	@echo "  1000 — Full exploit chain orchestrator"
	@echo "  500  — CMM splice (initial code exec)"
	@echo "  516  — KASLR bypass"
	@echo "  534  — SPTM race (kernel write)"
	@echo "  520  — Credential patch"
	@echo "  545  — Root FS remount"
	@echo "  546  — Sileo installer"

ios: ave_full_chain_ios

ave_full_chain_ios: $(SRC)
	$(IOS_CC) $(IOS_ARCH) $(IOS_MIN_VERSION) -isysroot $(IOS_SDK) \
		$(COMMON_CFLAGS) $(IOS_FRAMEWORKS) $(IOS_LDFLAGS) \
		-o $@ $<
	@echo "Built: $@ (iOS arm64)"
	@echo "Sign with: ldid -S $@"

mac: ave_full_chain_mac

ave_full_chain_mac: $(SRC)
	$(MAC_CC) $(MAC_CFLAGS) $(MAC_FRAMEWORKS) -o $@ $<
	@echo "Built: $@ (macOS simulation)"

clean:
	rm -f ave_full_chain_ios ave_full_chain_mac *.o *.dSYM
