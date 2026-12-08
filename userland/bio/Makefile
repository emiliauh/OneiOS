# Build and ad-hoc sign liboneios-bio.dylib (arm64e iOS 27, 4 KiB signature pages).
# Usage:
#   make -C userland/bio [OUT=/path/to/out]
#   make -C userland/bio test
SHELL := /bin/sh

REPO := $(abspath ../..)
OUT ?= $(REPO)/out/userland/bio
DYLIB := $(OUT)/liboneios-bio.dylib
CDHASHES := $(OUT)/cdhashes.txt

IOS_CLANG := $(REPO)/scripts/ios/ios-clang

CFLAGS := -dynamiclib -fobjc-arc -O2 -Wall -Wextra -Werror \
          -Wl,-no_warn_inits -Wl,-not_for_dyld_shared_cache \
          -I. -install_name /System/Library/Extensions/liboneios-bio.dylib
FRAMEWORKS := -framework Foundation -framework CoreFoundation

.PHONY: all test clean

all: $(DYLIB)

$(DYLIB): OneiOSBio.m oneios_bio_map.h
	@mkdir -p "$(OUT)"
	"$(IOS_CLANG)" $(CFLAGS) OneiOSBio.m $(FRAMEWORKS) -o "$(DYLIB)"
	@set -eu; \
	if command -v ldid >/dev/null 2>&1 && [ "$${ONEIOS_USE_LDID:-0}" = "1" ]; then \
		ldid -S "$(DYLIB)"; \
		printf 'signed via ldid: %s\n' "$(DYLIB)" | tee "$(CDHASHES)"; \
	else \
		. "$(REPO)/scripts/lib/oneios-tool.sh"; \
		oneios_tool "$(REPO)" >/dev/null; \
		if [ -z "$${IOS_CODESIGN_ALLOCATE:-}" ] && [ "$$(uname -s)" = Darwin ]; then \
			ALLOC=$$(xcrun --sdk iphoneos --find codesign_allocate 2>/dev/null || true); \
			if [ -n "$$ALLOC" ]; then \
				IOS_CODESIGN_ALLOCATE="$$ALLOC"; \
				export IOS_CODESIGN_ALLOCATE; \
			fi; \
		fi; \
		SIGN_LINE=$$("$$ONEIOS_TOOL" ios sign --identifier com.oneios.bio "$(DYLIB)"); \
		printf '%s\n' "$$SIGN_LINE"; \
		printf '%s\n' "$$SIGN_LINE" > "$(CDHASHES)"; \
	fi

test:
	sh tests/host.sh

clean:
	rm -f "$(DYLIB)" "$(CDHASHES)"
