// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The IPC socket: the input is what a client writes to it, read by the
 * daemon's own ipc_read(). Covers the framing in ipc.c (ipc_parse, the
 * multi-read reassembly), msg.c, and the commands behind it: route and
 * group add/remove with ranges, the show commands in every format, flush.
 *
 * ipc_read() is static, so ipc.c is compiled into this file.
 */
#include "ipc.c"

#include <fcntl.h>

#include "fuzz_common.h"

int fuzz_one(const uint8_t *data, size_t size)
{
	static const char base[] = FUZZ_BASE_CONF
		"mgroup from " FUZZ_IF_DN " group 225.1.2.3\n"
		"mroute from " FUZZ_IF_DN " group 225.1.2.3 to " FUZZ_IF_Q "\n"
		"mroute from " FUZZ_IF_DN " source fc00::1 group ff2e::42 to " FUZZ_IF_Q "\n"
		"mroute from nosuch0 group 225.3.2.1 to " FUZZ_IF_Q "\n";
	static int once;
	char drain[4096];
	int sv[2];

	if (!once) {
		once = 1;
		fuzz_daemon_init();
	}

	fuzz_reload((const uint8_t *)base, sizeof(base) - 1);

	/* socketpair() is not wrapped: a real stream pair, as accept() gives */
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv))
		abort();
	/* The client: sends, then reads replies as they come, never blocks us */
	fcntl(sv[0], F_SETFL, O_NONBLOCK);
	fcntl(sv[1], F_SETFL, O_NONBLOCK);

	if (size > 0 && write(sv[1], data, size) < 0) {
		/* larger than the socket buffer, the daemon sees a prefix */
	}
	shutdown(sv[1], SHUT_WR);

	ipc_read(sv[0]);

	while (read(sv[1], drain, sizeof(drain)) > 0)
		;
	close(sv[0]);
	close(sv[1]);

	fuzz_reload((const uint8_t *)"", 0);

	return 0;
}
