// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * smcroute.conf: the input is a configuration file, loaded the way SIGHUP
 * loads one. Covers conf.c, lib/fparseln.c, the address and range parsers
 * in inet.c, and what the directives drive: VIFs, group joins and their
 * ranges, routes, filters, proxy settings and the pending list.
 *
 * `include` matches nothing here (fuzz_shim.c).
 *
 * Built with -DFUZZ_SELFTEST it is the fuzz-selftest canary: an input
 * that holds "SMCFUZZ" reads one byte past its heap copy. libFuzzer
 * has to find that prefix from the seeds and ASan has to report the read.
 */
#define _GNU_SOURCE
#include <stdlib.h>
#include <string.h>

#include "fuzz_common.h"

#ifdef FUZZ_SELFTEST
volatile uint8_t fuzz_selftest_sink;

static void fuzz_selftest(const uint8_t *data, size_t size)
{
	uint8_t *copy;

	/* libFuzzer hooks memmem(), as it hooks the parser's string
	 * compares, and learns the needle from it */
	if (!memmem(data, size, "SMCFUZZ", 7))
		return;
	copy = fuzz_dup(data, size);
	fuzz_selftest_sink = copy[size];
	free(copy);
}
#endif

int fuzz_one(const uint8_t *data, size_t size)
{
	static int once;

	if (!once) {
		once = 1;
		fuzz_daemon_init();
	}

#ifdef FUZZ_SELFTEST
	fuzz_selftest(data, size);
#endif
	fuzz_reload(data, size);
	/* and what a reload to an empty file has to take down again */
	fuzz_reload((const uint8_t *)"", 0);

	return 0;
}
