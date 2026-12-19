// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * rtnetlink link events: the input is one datagram on the netlink socket,
 * read by the daemon's own callback. Covers the message and attribute
 * walk in ifevent_nl.c (bridge port state from IFLA_PROTINFO) and the
 * topology change it reports to the proxy.
 *
 * The sender is the kernel, so this is robustness more than attack
 * surface. nl_cb() is static, so ifevent_nl.c is compiled into this file.
 */
#include "ifevent_nl.c"

#include <stdlib.h>

#include "fuzz_common.h"

int fuzz_one(const uint8_t *data, size_t size)
{
	static const char base[] = FUZZ_BASE_CONF;
	static int once;
	int sv[2];

	if (!once) {
		once = 1;
		fuzz_daemon_init();
	}

	fuzz_reload((const uint8_t *)base, sizeof(base) - 1);

	if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv))
		abort();
	if (send(sv[1], data, size, MSG_DONTWAIT) < 0) {
		/* too large for a datagram, nothing to read */
	}
	nl_cb(sv[0], NULL);
	close(sv[0]);
	close(sv[1]);

	fuzz_reload((const uint8_t *)"", 0);

	return 0;
}
