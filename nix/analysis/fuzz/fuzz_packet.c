// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Packets from the network and upcalls from the kernel: IGMP v1-v3, MLD
 * v1-v2, multicast router solicitations, and the IGMPMSG / MRT6MSG
 * NOCACHE and WRONGVIF messages. Covers igmp.c, mld.c, mrdisc.c, the
 * receive handlers in mroute.c and the proxy state machine in proxy.c.
 *
 * The input is a sequence of packets, so that a report can be followed by
 * a leave or a query:
 *
 *   flags:1  len:2 (little endian)  payload:len
 *
 *   flags 0x01  IPv6 socket (handle_nocache6), else IPv4 (handle_nocache4)
 *         0x06  receiving interface: fz0, fz1, fz2 or none
 *         0x08  IPv6 hop limit 64 instead of 1
 *         0x10  IPv6 source is global instead of link-local
 *         0x20  hand the payload straight to igmp_recv()/mld_recv() and
 *               mrdisc_recv*() in an exact-size heap buffer, so that a read
 *               past the packet is an ASan report; otherwise it goes through
 *               the socket handler, as from kern_recv()
 *
 * The handlers are static, so mroute.c is compiled into this file.  The
 * packet reaches them through a wrapped kern_recv(), or, once the handlers
 * read with kern_drain(), a wrapped kern_drain(): kern_drain() calls
 * kern_recv() inside kern.c, where --wrap does not reach.  Both wrappers
 * drop a packet larger than the buffer, as the real ones do.  A packet
 * neither wrapper took aborts the run, so a change in how the handlers
 * read fails fuzz-replay instead of silently fuzzing nothing.
 */
#include "mroute.c"

#include "igmp.h"
#include "mld.h"

#include <stdlib.h>			/* abort() */

#include "fuzz_common.h"

static const uint8_t *pkt;
static size_t         pkt_len;
static struct kern_rx pkt_rx;
static int            pkt_taken;	/* a wrapper handed out the packet */

ssize_t __wrap_kern_recv(int sd, void *buf, size_t len, struct kern_rx *rx);
ssize_t __wrap_kern_recv(int sd, void *buf, size_t len, struct kern_rx *rx)
{
	(void)sd;
	pkt_taken = 1;
	if (pkt_len > len) {
		errno = EMSGSIZE;
		return -1;
	}
	memcpy(buf, pkt, pkt_len);
	*rx = pkt_rx;

	return (ssize_t)pkt_len;
}

#ifdef KERN_DRAIN_MAX
/* One packet per wakeup: the input's sequence is the order of wakeups */
int __wrap_kern_drain(int sd, void *buf, size_t len, int max, kern_rx_fn *fn);
int __wrap_kern_drain(int sd, void *buf, size_t len, int max, kern_rx_fn *fn)
{
	struct kern_rx rx = pkt_rx;

	(void)sd;
	pkt_taken = 1;
	if (max < 1 || pkt_len > len)
		return 0;
	memcpy(buf, pkt, pkt_len);
	fn(buf, (int)pkt_len, &rx);

	return 1;
}
#endif

static void deliver(uint8_t flags, const uint8_t *data, size_t len)
{
	static const int ifindex[] = { FUZZ_IF_UP_IDX, FUZZ_IF_DN_IDX, FUZZ_IF_Q_IDX, 0 };
	struct in6_addr src = { 0 };
	uint8_t *copy;

	memset(&pkt_rx, 0, sizeof(pkt_rx));
	pkt_rx.ifindex = ifindex[(flags >> 1) & 3];
	pkt_rx.hlim    = flags & 0x08 ? 64 : 1;
	if (flags & 0x10) {
		src.s6_addr[0] = 0x20;
		src.s6_addr[1] = 0x01;
	} else {
		src.s6_addr[0] = 0xfe;
		src.s6_addr[1] = 0x80;
	}
	src.s6_addr[15] = 0x99;
	if (flags & 0x01)
		inet_addr6_set(&pkt_rx.src, &src);

	if (!(flags & 0x20)) {
		pkt       = data;
		pkt_len   = len;
		pkt_taken = 0;
		if (flags & 0x01)
			handle_nocache6(-1, NULL);
		else
			handle_nocache4(-1, NULL);
		if (!pkt_taken) {
			fprintf(stderr, "fuzz_packet: handle_nocache%d() read neither "
				"kern_recv() nor kern_drain(), fix the wrappers\n",
				flags & 0x01 ? 6 : 4);
			abort();
		}
		return;
	}

	copy = fuzz_dup(data, len);
	if (flags & 0x01) {
		mrdisc_recv6(pkt_rx.ifindex, copy, len);
		mld_recv(pkt_rx.ifindex, &pkt_rx.src, pkt_rx.hlim, copy, len);
	} else if (len >= sizeof(struct ip)) {
		/* the length check handle_nocache4() makes before either */
		mrdisc_recv(pkt_rx.ifindex, copy, len);
		igmp_recv(pkt_rx.ifindex, copy, len);
	}
	free(copy);
}

int fuzz_one(const uint8_t *data, size_t size)
{
	static const char base[] = FUZZ_BASE_CONF
		"mroute from " FUZZ_IF_DN " group 225.1.2.0/24 to " FUZZ_IF_Q "\n"
		"mroute from " FUZZ_IF_DN " group ff2e::/64 to " FUZZ_IF_Q "\n";
	static int once;

	if (!once) {
		once = 1;
		fuzz_daemon_init();
	}

	fuzz_reload((const uint8_t *)base, sizeof(base) - 1);

	while (size >= 3) {
		size_t len = (size_t)data[1] | ((size_t)data[2] << 8);
		uint8_t flags = data[0];

		data += 3;
		size -= 3;
		if (len > size)
			len = size;

		deliver(flags, data, len);

		data += len;
		size -= len;
	}

	fuzz_reload((const uint8_t *)"", 0);

	return 0;
}
