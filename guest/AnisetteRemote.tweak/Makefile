# AnisetteRemote — AuthKit tweak for vphone guest (arm64e iphoneos)

SRCS := AnisetteRemote.m
OUT  := AnisetteRemote.dylib
INSTALL_NAME := /usr/lib/TweakInject/AnisetteRemote.dylib

.PHONY: all clean

all: $(OUT)

$(OUT): $(SRCS)
	@echo "=== Building AnisetteRemote (arm64e, iphoneos) ==="
	xcrun -sdk iphoneos clang -arch arm64e -Os -fobjc-arc \
		-dynamiclib \
		-install_name $(INSTALL_NAME) \
		-I. \
		-o $@ $(SRCS) \
		-framework Foundation \
		-lobjc
	@echo "  built OK ($$(stat -f%z $(OUT)) bytes)"

clean:
	rm -f $(OUT)
