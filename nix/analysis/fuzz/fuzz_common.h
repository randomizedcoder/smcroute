// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Shared by the out-of-tree libFuzzer harnesses for smcrouted.
 *
 * The harnesses link the daemon's own objects and run them without root
 * and without a multicast-capable kernel: fuzz_shim.c stands in for the
 * kernel (see there). State is the daemon's real state, set up once with
 * the same calls as start_server() and brought back to a known point
 * between inputs with the daemon's own reload path.
 */
#ifndef SMCROUTE_FUZZ_COMMON_H
#define SMCROUTE_FUZZ_COMMON_H

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

/* Each harness: one input through the daemon. */
int fuzz_one(const uint8_t *data, size_t size);

/*
 * Set while fuzz_one() runs. The shim swallows the daemon's sigaction()
 * calls, but --wrap also catches libFuzzer's own, which must get through:
 * its SIGALRM handler is what turns a hang into a report.
 */
extern int fuzz_in_target;

/* Interfaces the shim's getifaddrs() reports: name and ifindex. */
#define FUZZ_IF_UP     "fz0"
#define FUZZ_IF_UP_IDX 10
#define FUZZ_IF_DN     "fz1"
#define FUZZ_IF_DN_IDX 11
#define FUZZ_IF_Q      "fz2"
#define FUZZ_IF_Q_IDX  12

/* One proxy upstream, two downstreams, one of them an eager querier. */
#define FUZZ_BASE_CONF                                   \
	"phyint " FUZZ_IF_UP " enable upstream\n"        \
	"phyint " FUZZ_IF_DN " enable mrdisc downstream\n" \
	"phyint " FUZZ_IF_Q " enable downstream proxy-querier\n"

/* start_server() without root, the IPC socket and the netlink listener */
void fuzz_daemon_init(void);

/* reload() with @conf as the configuration file */
void fuzz_reload(const uint8_t *conf, size_t len);

/* An exact-size heap copy, so that an overread is an ASan report */
uint8_t *fuzz_dup(const uint8_t *data, size_t len);

#endif
