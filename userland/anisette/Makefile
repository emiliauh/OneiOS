# Build and ad-hoc sign liboneios-anisette.dylib (arm64e iOS 27, 4 KiB signature pages).
# Usage:
#   make -C userland/anisette [OUT=/path/to/out]
#   make -C userland/anisette test
SHELL := /bin/sh

REPO := $(abspath ../..)
OUT ?= $(REPO)/out/userland/anisette
DYLIB := $(OUT)/liboneios-anisette.dylib
CDHASHES := $(OUT)/cdhashes.txt

IOS_CLANG := $(REPO)/scripts/ios/ios-clang

SRCS := OneiOSAnisette.m $(wildcard OneiOSAnisetteHeaders.m)
HDRS := oneios_anisette_proto.h $(wildcard oneios_anisette_headers.h)
WEAK_LDFLAGS := $(if $(wildcard OneiOSAnisetteHeaders.m),,-Wl,-U,_oneios_anisette_install_header_hooks)

CFLAGS := -dynamiclib -fobjc-arc -O2 -Wall -Wextra -Werror \
          -Wl,-no_warn_inits -Wl,-not_for_dyld_shared_cache \
          $(WEAK_LDFLAGS) \
          -I. -install_name /System/Library/Extensions/liboneios-anisette.dylib
FRAMEWORKS := -framework Foundation -framework Security

.PHONY: all test clean

all: $(DYLIB)

$(DYLIB): $(SRCS) $(HDRS)
	@mkdir -p "$(OUT)"
	"$(IOS_CLANG)" $(CFLAGS) $(SRCS) $(FRAMEWORKS) -o "$(DYLIB)"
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
		SIGN_LINE=$$("$$ONEIOS_TOOL" ios sign --identifier com.oneios.anisette "$(DYLIB)"); \
		printf '%s\n' "$$SIGN_LINE"; \
		printf '%s\n' "$$SIGN_LINE" > "$(CDHASHES)"; \
	fi

test:
	bash tests/host.sh

clean:
	rm -f "$(DYLIB)" "$(CDHASHES)"
