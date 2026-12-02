# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# chnonroot: build, test, install.
# The binary needs no privileges of its own: every run creates a user namespace.

CC       ?= cc
# x86 only: GCC refuses it for other targets
CF_PROT := $(shell $(CC) -fcf-protection -Werror -c -x c /dev/null -o /dev/null >/dev/null 2>&1 && echo -fcf-protection)
CFLAGS   := -std=c11 -D_GNU_SOURCE -O2 -g -Wall -Wextra -Werror \
            -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fstack-clash-protection \
            $(CF_PROT) -fPIE
LDFLAGS  += -pie -Wl,-z,relro,-z,now,-z,noexecstack
PREFIX   ?= /usr/local
DESTDIR  ?=

SRCS := chnonroot.c setup.c idmap.c seccomp.c
OBJS := $(SRCS:%.c=build/%.o)

.PHONY: all test install uninstall clean

all: build/chnonroot

build/%.o: %.c chnonroot.h idmap.h
	@mkdir -p build
	$(CC) $(CFLAGS) $(CPPFLAGS) -c $< -o $@

build/chnonroot: $(OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) $(OBJS) -o $@

build/testhelper: tests/helper.c
	@mkdir -p build
	-$(CC) -std=c11 -D_GNU_SOURCE -O2 -Wall -Wextra -static $< -o $@

build/testhelper32: tests/helper32.c
	@mkdir -p build
	-@$(CC) -m32 -std=c11 -O2 -static $< -o $@ 2>/dev/null

test: build/chnonroot build/testhelper build/testhelper32
	@CHNONROOT=$(CURDIR)/build/chnonroot HELPER=$(CURDIR)/build/testhelper HELPER32=$(CURDIR)/build/testhelper32 bash tests/run.sh

install: build/chnonroot
	install -d $(DESTDIR)$(PREFIX)/bin $(DESTDIR)$(PREFIX)/share/man/man1
	install -m 755 build/chnonroot $(DESTDIR)$(PREFIX)/bin/chnonroot
	install -m 644 chnonroot.1 $(DESTDIR)$(PREFIX)/share/man/man1/chnonroot.1

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/chnonroot
	rm -f $(DESTDIR)$(PREFIX)/share/man/man1/chnonroot.1

clean:
	rm -rf build
