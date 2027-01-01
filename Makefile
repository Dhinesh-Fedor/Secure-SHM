# Run 'make help' for the list of targets.

VERSION := $(shell sed -n 's/^\#define SSHM_VERSION "\(.*\)"/\1/p' include/sshm.h)
SOVERSION := $(firstword $(subst ., ,$(VERSION)))

CC ?= cc
CFLAGS ?= -O2 -g
WARNINGS := -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wstrict-prototypes -Wvla
HARDENING := -fstack-protector-strong
override CFLAGS += -std=c11 -fPIC -fvisibility=hidden $(WARNINGS) $(HARDENING)
override CPPFLAGS += -Iinclude

PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
LIBDIR ?= $(PREFIX)/lib
INCLUDEDIR ?= $(PREFIX)/include
MANDIR ?= $(PREFIX)/share/man
DESTDIR ?=

BUILD ?= build
LIB_OBJS := $(patsubst src/%.c,$(BUILD)/src/%.o,$(wildcard src/*.c))
CLI_OBJS := $(patsubst cli/%.c,$(BUILD)/cli/%.o,$(wildcard cli/*.c))
TESTS := $(patsubst tests/%.c,$(BUILD)/tests/%,$(wildcard tests/test_*.c))
EXAMPLES := $(patsubst examples/%.c,$(BUILD)/examples/%,$(wildcard examples/*.c))

STATIC := $(BUILD)/libsshm.a
SHARED := $(BUILD)/libsshm.so.$(VERSION)
CLI := $(BUILD)/sshm

.PHONY: all
all: $(STATIC) $(SHARED) $(CLI) $(EXAMPLES)  ## Build everything

$(BUILD)/%.o: %.c
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -MMD -MP -c -o $@ $<

$(STATIC): $(LIB_OBJS)
	rm -f $@
	$(AR) rcs $@ $^

$(SHARED): $(LIB_OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -shared -Wl,-soname,libsshm.so.$(SOVERSION) -o $@ $^

# The command is linked statically, so that it works from any prefix.
$(CLI): $(CLI_OBJS) $(STATIC)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

$(TESTS) $(EXAMPLES): $(BUILD)/%: $(BUILD)/%.o $(STATIC)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ -pthread

.PHONY: check
check: $(TESTS) $(CLI) $(EXAMPLES)  ## Run the tests
	@for test in $(TESTS); do echo "== $$test"; $$test || exit 1; done
	@echo "== tests/cli.sh"; BUILD=$(BUILD) sh tests/cli.sh

.PHONY: test
test: check

SANITIZE := -fsanitize=address,undefined -fno-sanitize-recover=all

.PHONY: check-sanitize
check-sanitize:  ## Run the tests with memory and undefined behaviour checks
	$(MAKE) BUILD=$(BUILD)/sanitize CFLAGS="-O1 -g $(SANITIZE)" check

.PHONY: check-valgrind
check-valgrind: $(TESTS)  ## Run the library tests under Valgrind (slow)
	@for test in $(TESTS); do echo "== $$test"; TEST_TIMEOUT=900 valgrind -q --leak-check=full \
		--errors-for-leak-kinds=definite,indirect,possible \
		--error-exitcode=99 $$test || exit 1; done

FUZZ_SECONDS ?= 60

.PHONY: fuzz
fuzz:  ## Attack the library with random input (needs clang; FUZZ_SECONDS=60)
	@mkdir -p $(BUILD)/corpus
	clang $(CPPFLAGS) -std=c11 -O1 -g -fsanitize=fuzzer,address,undefined \
		-fno-sanitize-recover=all -o $(BUILD)/fuzz_peer tests/fuzz_peer.c src/*.c
	$(BUILD)/fuzz_peer -max_total_time=$(FUZZ_SECONDS) -timeout=10 -print_final_stats=1 \
		$(BUILD)/corpus

.PHONY: install
install: $(STATIC) $(SHARED) $(CLI)  ## Install to PREFIX (default /usr/local)
	install -d $(DESTDIR)$(BINDIR) $(DESTDIR)$(LIBDIR)/pkgconfig \
		$(DESTDIR)$(INCLUDEDIR) $(DESTDIR)$(MANDIR)/man1
	install -m 755 $(CLI) $(DESTDIR)$(BINDIR)/sshm
	install -m 644 $(STATIC) $(DESTDIR)$(LIBDIR)/libsshm.a
	install -m 755 $(SHARED) $(DESTDIR)$(LIBDIR)/libsshm.so.$(VERSION)
	ln -sf libsshm.so.$(VERSION) $(DESTDIR)$(LIBDIR)/libsshm.so.$(SOVERSION)
	ln -sf libsshm.so.$(SOVERSION) $(DESTDIR)$(LIBDIR)/libsshm.so
	install -m 644 include/sshm.h $(DESTDIR)$(INCLUDEDIR)/sshm.h
	install -m 644 man/sshm.1 $(DESTDIR)$(MANDIR)/man1/sshm.1
	sed -e 's|@PREFIX@|$(PREFIX)|' -e 's|@LIBDIR@|$(LIBDIR)|' \
		-e 's|@INCLUDEDIR@|$(INCLUDEDIR)|' -e 's|@VERSION@|$(VERSION)|' \
		src/sshm.pc.in > $(DESTDIR)$(LIBDIR)/pkgconfig/sshm.pc
	chmod 644 $(DESTDIR)$(LIBDIR)/pkgconfig/sshm.pc

.PHONY: uninstall
uninstall:  ## Remove what 'make install' installed
	rm -f $(DESTDIR)$(BINDIR)/sshm $(DESTDIR)$(INCLUDEDIR)/sshm.h \
		$(DESTDIR)$(MANDIR)/man1/sshm.1 $(DESTDIR)$(LIBDIR)/pkgconfig/sshm.pc \
		$(DESTDIR)$(LIBDIR)/libsshm.a $(DESTDIR)$(LIBDIR)/libsshm.so \
		$(DESTDIR)$(LIBDIR)/libsshm.so.$(SOVERSION) \
		$(DESTDIR)$(LIBDIR)/libsshm.so.$(VERSION)

.PHONY: clean
clean:  ## Delete the build directory
	rm -rf $(BUILD)

.PHONY: help
help:  ## Show this list
	@sed -n 's/^\([a-z-]*\):.*## \(.*\)/  \1\t\2/p' $(MAKEFILE_LIST) | expand -t 20

-include $(LIB_OBJS:.o=.d) $(CLI_OBJS:.o=.d) $(TESTS:=.d) $(EXAMPLES:=.d)
