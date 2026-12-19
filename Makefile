# keychain-env
#   make          build build/keychain-env
#   make test     build a test variant (file store, scripted confirmation)
#                 and run test.sh against it
#   make sign     sign build/keychain-env with the hardened runtime; ad hoc
#                 unless IDENTITY names a certificate (see README)
#   make install  sign, then copy it root-owned into $(PREFIX)/bin (sudo)
PREFIX ?= /usr/local
IDENTITY ?= -
SWIFTC ?= xcrun swiftc
SWIFTFLAGS = -O
# The xcrun shims (/usr/bin/make, /usr/bin/swiftc) point TMPDIR at the real
# per-user temp folder, which a sandbox may not let you write. The compiler
# gets a temp folder of its own instead.
COMPILE = mkdir -p build/tmp && TMPDIR=$(CURDIR)/build/tmp $(SWIFTC) $(SWIFTFLAGS)

# Some Command Line Tools releases install the SwiftBridging module map
# twice (module.modulemap and bridging.modulemap), and every compile fails
# with "redefinition of module 'SwiftBridging'". Hide the second copy.
DUPLICATE_MODULEMAP := /Library/Developer/CommandLineTools/usr/include/swift/bridging.modulemap
ifneq ($(wildcard $(DUPLICATE_MODULEMAP)),)
OVERLAY := build/overlay.yaml
SWIFTFLAGS += -vfsoverlay $(OVERLAY) -Xcc -ivfsoverlay -Xcc $(OVERLAY)
endif

.PHONY: all test sign install clean

all: build/keychain-env

build:
	mkdir -p build

build/overlay.yaml: | build
	: > build/empty.modulemap
	printf '%s\n' '{"version":0,"case-sensitive":"false","roots":[{"type":"file","name":"$(DUPLICATE_MODULEMAP)","external-contents":"$(CURDIR)/build/empty.modulemap"}]}' > $@

build/keychain-env: keychain-env.swift $(OVERLAY) | build
	$(COMPILE) -o $@ keychain-env.swift

# Signed ad hoc with the hardened runtime, like a release build, so the test
# can check that DYLD_INSERT_LIBRARIES does not reach it.
build/keychain-env-test: keychain-env.swift $(OVERLAY) | build
	$(COMPILE) -D TESTING -o $@ keychain-env.swift
	codesign --force --sign - --options runtime $@

test: build/keychain-env-test
	mkdir -p build/tmp && TMPDIR=$(CURDIR)/build/tmp bash test.sh build/keychain-env-test

sign: build/keychain-env
	codesign --force --sign "$(IDENTITY)" --options runtime --identifier local.keychain-env build/keychain-env
	codesign --verify --strict --verbose=1 build/keychain-env

install: sign
	sudo install -o root -g wheel -m 755 build/keychain-env $(PREFIX)/bin/keychain-env

clean:
	rm -rf build
