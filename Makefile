# keychain-env
#   make                 build build/keychain-env
#   make test            build a test variant (file store, scripted
#                        confirmation) and run test.sh against it
#   make install         sign ad hoc (hardened runtime), copy it root-owned
#                        into $(PREFIX)/bin (sudo), run keychain-env migrate
#   make install-signed  the same, signed with your certificate: unlocks
#                        SIGNING_KEYCHAIN, signs, locks it again
#   make sign / sign-cert  only the signing step of each
# Machine-specific settings (IDENTITY, SIGNING_KEYCHAIN) go in local.mk,
# which is not committed. See README for creating the certificate.
-include local.mk
PREFIX ?= /usr/local
IDENTITY ?= keychain-env
SIGNING_KEYCHAIN ?= $(HOME)/Library/Keychains/signing.keychain-db
CODESIGN = codesign --force --options runtime --identifier local.keychain-env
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

.PHONY: all test sign sign-cert install install-signed clean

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
	$(CODESIGN) --sign - build/keychain-env
	codesign --verify --strict --verbose=1 build/keychain-env

# One shell with an exit trap, so the keychain is locked again even when
# signing fails or is interrupted.
sign-cert: build/keychain-env
	@test -f "$(SIGNING_KEYCHAIN)" || { echo 'No signing keychain at $(SIGNING_KEYCHAIN): create it (see README) or set SIGNING_KEYCHAIN'; exit 1; }
	trap 'security lock-keychain "$(SIGNING_KEYCHAIN)"' EXIT; trap 'exit 130' INT TERM; \
	  security unlock-keychain "$(SIGNING_KEYCHAIN)" && \
	  $(CODESIGN) --sign "$(IDENTITY)" --keychain "$(SIGNING_KEYCHAIN)" build/keychain-env \
	  || { echo 'Signing failed: is there a "$(IDENTITY)" certificate in $(SIGNING_KEYCHAIN)? (see README)'; exit 1; }
	codesign --verify --strict --verbose=1 build/keychain-env

# After installing, the new build saves the store again (keychain-env
# migrate), so only it is trusted and later launches are not asked.
install: sign
	sudo install -o root -g wheel -m 755 build/keychain-env $(PREFIX)/bin/keychain-env
	$(PREFIX)/bin/keychain-env migrate

install-signed: sign-cert
	sudo install -o root -g wheel -m 755 build/keychain-env $(PREFIX)/bin/keychain-env
	$(PREFIX)/bin/keychain-env migrate

clean:
	rm -rf build
