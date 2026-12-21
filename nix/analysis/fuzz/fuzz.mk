# SPDX-License-Identifier: GPL-2.0-or-later
#
# Build the out-of-tree fuzz harnesses against a configured SMCRoute tree.
# Used from src/ as:
#   make -f Makefile -f .../fuzz.mk FUZZ_SRC=... FUZZ_OUT=... fuzz-all
# so the daemon's objects are compiled by automake's own rules, with the
# flags configure was given, and the harnesses link exactly those objects.

FUZZ_SRC ?= ../nix/analysis/fuzz
FUZZ_OUT ?= fuzz-out
NM ?= nm

FUZZ_CC = $(CC) $(DEFS) $(DEFAULT_INCLUDES) $(INCLUDES) $(smcrouted_CPPFLAGS) \
	$(CPPFLAGS) $(smcrouted_CFLAGS) $(CFLAGS) -I$(FUZZ_SRC) -I$(srcdir) \
	-Wno-unused-function -Wno-unused-parameter

# Calls that fuzz_shim.c answers instead of libc and the kernel.
FUZZ_WRAP = socket setsockopt setsourcefilter sendto ioctl getifaddrs \
	freeifaddrs if_nametoindex if_indextoname glob fopen syslog vsyslog sigaction \
	timer_create timer_settime timer_delete
comma := ,
FUZZ_LDFLAGS = $(addprefix -Wl$(comma)--wrap=,$(FUZZ_WRAP))

# The daemon without main(): smcrouted.c holds the globals the other
# objects use, so it is compiled with main renamed.
FUZZ_DAEMON = $(filter-out smcrouted-smcrouted.$(OBJEXT),$(smcrouted_OBJECTS))
FUZZ_COMMON = $(FUZZ_OUT)/obj/fuzz_shim.o $(FUZZ_OUT)/obj/fuzz_daemon.o \
	$(FUZZ_OUT)/obj/daemon_main.o

# A harness that compiles a daemon source into itself leaves out its object.
fuzz_conf_SKIP    =
fuzz_ipc_SKIP     = smcrouted-ipc.$(OBJEXT)
fuzz_packet_SKIP  = smcrouted-mroute.$(OBJEXT)
fuzz_netlink_SKIP = smcrouted-ifevent_nl.$(OBJEXT)

FUZZERS = fuzz_conf fuzz_ipc fuzz_packet fuzz_netlink

FUZZ_BINS = $(addprefix $(FUZZ_OUT)/bin/,$(FUZZERS))
REPLAY_BINS = $(addprefix $(FUZZ_OUT)/bin/replay_,$(patsubst fuzz_%,%,$(FUZZERS)))

.PHONY: fuzz-all replay-all
fuzz-all: $(FUZZ_BINS) $(REPLAY_BINS) $(FUZZ_OUT)/bin/selftest_conf
replay-all: $(REPLAY_BINS)

$(FUZZ_OUT)/obj/%.o: $(FUZZ_SRC)/%.c $(FUZZ_SRC)/fuzz_common.h
	@mkdir -p $(@D)
	$(FUZZ_CC) -c -o $@ $<

$(FUZZ_OUT)/obj/daemon_main.o: $(srcdir)/smcrouted.c
	@mkdir -p $(@D)
	$(FUZZ_CC) -Dmain=smcrouted_main -c -o $@ $<

# fuzz_conf with the planted bug of the fuzz-selftest canary
$(FUZZ_OUT)/obj/selftest_conf.o: $(FUZZ_SRC)/fuzz_conf.c $(FUZZ_SRC)/fuzz_common.h
	@mkdir -p $(@D)
	$(FUZZ_CC) -DFUZZ_SELFTEST -c -o $@ $<

$(FUZZ_OUT)/bin/selftest_conf: $(FUZZ_OUT)/obj/selftest_conf.o $(FUZZ_COMMON) $(FUZZ_DAEMON) $(smcrouted_DEPENDENCIES)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(LDFLAGS) $(FUZZ_LDFLAGS) -fsanitize=fuzzer -o $@ \
	  $< $(FUZZ_COMMON) $(FUZZ_DAEMON) $(smcrouted_LDADD)

# Which daemon objects carry the instrumentation: coverage for libFuzzer,
# ASan checks. The selftest fails on an object without coverage.
.PHONY: fuzz-instrumented
fuzz-instrumented: $(FUZZ_DAEMON)
	@mkdir -p $(FUZZ_OUT)
	@for o in $(FUZZ_DAEMON); do \
	  syms=$$($(NM) -u $$o); \
	  cov=no; asan=no; \
	  case "$$syms" in *__sanitizer_cov*) cov=yes ;; esac; \
	  case "$$syms" in *__asan_*) asan=yes ;; esac; \
	  printf '%s cov=%s asan=%s\n' $$o $$cov $$asan; \
	done > $(FUZZ_OUT)/instrumented.txt

# fuzz_packet delivers its packets through kern_recv(), or kern_drain()
# where the handlers use it; wrapping a symbol nothing calls is harmless.
fuzz_packet_LDFLAGS = -Wl,--wrap=kern_recv -Wl,--wrap=kern_drain

# libFuzzer binaries
$(FUZZ_OUT)/bin/fuzz_%: $(FUZZ_OUT)/obj/fuzz_%.o $(FUZZ_COMMON) $(FUZZ_DAEMON) $(smcrouted_DEPENDENCIES)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(LDFLAGS) $(FUZZ_LDFLAGS) $(fuzz_$*_LDFLAGS) -fsanitize=fuzzer -o $@ \
	  $< $(FUZZ_COMMON) $(filter-out $(fuzz_$*_SKIP),$(FUZZ_DAEMON)) $(smcrouted_LDADD)

# plain-main replay binaries over the same objects
$(FUZZ_OUT)/bin/replay_%: $(FUZZ_OUT)/obj/fuzz_%.o $(FUZZ_OUT)/obj/replay_main.o $(FUZZ_COMMON) $(FUZZ_DAEMON) $(smcrouted_DEPENDENCIES)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(LDFLAGS) $(FUZZ_LDFLAGS) $(fuzz_$*_LDFLAGS) -o $@ \
	  $< $(FUZZ_OUT)/obj/replay_main.o $(FUZZ_COMMON) $(filter-out $(fuzz_$*_SKIP),$(FUZZ_DAEMON)) $(smcrouted_LDADD)
