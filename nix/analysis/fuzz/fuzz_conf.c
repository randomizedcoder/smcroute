// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * smcroute.conf: the input is a configuration file, loaded the way SIGHUP
 * loads one. Covers conf.c, lib/fparseln.c, the address and range parsers
 * in inet.c, and what the directives drive: VIFs, group joins and their
 * ranges, routes, filters, proxy settings and the pending list.
 *
 * `include` matches nothing here (fuzz_shim.c).
 */
#include "fuzz_common.h"

int fuzz_one(const uint8_t *data, size_t size)
{
	static int once;

	if (!once) {
		once = 1;
		fuzz_daemon_init();
	}

	fuzz_reload(data, size);
	/* and what a reload to an empty file has to take down again */
	fuzz_reload((const uint8_t *)"", 0);

	return 0;
}
