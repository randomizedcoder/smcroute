// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * The kernel, as far as the fuzzed daemon can tell.
 *
 * smcrouted needs root, raw sockets and the kernel's multicast routing
 * tables. Linked with -Wl,--wrap=..., every call below from the daemon's
 * objects lands here instead of in libc:
 *
 *   socket            any socket is a local datagram socket: a real fd that
 *                     can be closed and polled, connected to nothing; fds
 *                     from FUZZ_MAX_FD up fail with EMFILE, as under the
 *                     usual ulimit -n of 1024, so that a wide join range
 *                     stops where it would on a host
 *   setsockopt,       succeed: MRT_INIT, MRT_ADD_VIF, MRT_ADD_MFC and the
 *   setsourcefilter   group joins all "work"
 *   sendto            packets are dropped, reported as sent
 *   ioctl             no VLANs, route counters read as zero
 *   getifaddrs,       three multicast interfaces, fz0..fz2, each with an
 *   if_nametoindex,   IPv4 and a link-local IPv6 address
 *   if_indextoname
 *   glob              matches nothing: `include` cannot reach the host's
 *                     files (/dev/zero, the input itself)
 *   fopen             as libc, but /proc/sys is read-only
 *   syslog, vsyslog   discarded; vsyslog() formats into a scratch buffer
 *                     first, so the sanitizers still see the arguments.
 *                     Nothing reaches /dev/log, whose sendto() blocks
 *                     while journald is busy and turned inputs into
 *                     timeouts on a loaded host
 *   sigaction,        nothing while an input runs: libFuzzer keeps SIGALRM
 *   timer_*           for its own timeouts (its own sigaction() calls go
 *                     through), and no timer ever fires mid-input
 */
#include <errno.h>
#include <glob.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>
#include <linux/sockios.h>

#include "fuzz_common.h"

int __real_socket(int domain, int type, int protocol);
FILE *__real_fopen(const char *path, const char *mode);
int __real_sigaction(int signo, const struct sigaction *act, struct sigaction *old);

#define FUZZ_MAX_FD 1024

int __wrap_socket(int domain, int type, int protocol)
{
	int sd;

	(void)domain;
	(void)protocol;

	sd = __real_socket(AF_UNIX, SOCK_DGRAM | (type & (SOCK_CLOEXEC | SOCK_NONBLOCK)), 0);
	if (sd >= FUZZ_MAX_FD) {
		close(sd);
		errno = EMFILE;
		return -1;
	}

	return sd;
}

int __wrap_setsockopt(int sd, int level, int opt, const void *val, socklen_t len)
{
	(void)sd;
	(void)level;
	(void)opt;
	(void)val;
	(void)len;

	return 0;
}

int __wrap_setsourcefilter(int sd, uint32_t ifindex, const struct sockaddr *group, socklen_t len,
			   uint32_t fmode, uint32_t num, const struct sockaddr_storage *srcs)
{
	(void)sd;
	(void)ifindex;
	(void)group;
	(void)len;
	(void)fmode;
	(void)num;
	(void)srcs;

	return 0;
}

ssize_t __wrap_sendto(int sd, const void *buf, size_t len, int flags, const struct sockaddr *to, socklen_t tolen)
{
	(void)sd;
	(void)buf;
	(void)flags;
	(void)to;
	(void)tolen;

	return (ssize_t)len;
}

int __wrap_ioctl(int sd, unsigned long req, ...)
{
	(void)sd;

	/* SIOCGETSGCNT and SIOCGETSGCNT_IN6: counters stay as the caller zeroed them */
	if (req == SIOCPROTOPRIVATE + 1)
		return 0;

	errno = EINVAL;
	return -1;
}

static const struct {
	const char   *name;
	unsigned int  index;
} ifs[] = {
	{ FUZZ_IF_UP, FUZZ_IF_UP_IDX },
	{ FUZZ_IF_DN, FUZZ_IF_DN_IDX },
	{ FUZZ_IF_Q,  FUZZ_IF_Q_IDX  },
};
#define NIFS (sizeof(ifs) / sizeof(ifs[0]))

int __wrap_getifaddrs(struct ifaddrs **out)
{
	static struct ifaddrs       ifa[NIFS * 2];
	static struct sockaddr_in   sin[NIFS];
	static struct sockaddr_in6  sin6[NIFS];
	size_t i;

	for (i = 0; i < NIFS; i++) {
		struct ifaddrs *v4 = &ifa[i * 2], *v6 = &ifa[i * 2 + 1];

		sin[i].sin_family = AF_INET;
		sin[i].sin_addr.s_addr = htonl(0x0a000001 + ((uint32_t)i << 8)); /* 10.0.i.1 */

		sin6[i].sin6_family = AF_INET6;
		sin6[i].sin6_addr.s6_addr[0] = 0xfe;
		sin6[i].sin6_addr.s6_addr[1] = 0x80;
		sin6[i].sin6_addr.s6_addr[15] = (uint8_t)(i + 1);
		sin6[i].sin6_scope_id = ifs[i].index;

		v4->ifa_name  = (char *)ifs[i].name;
		v4->ifa_flags = IFF_UP | IFF_RUNNING | IFF_MULTICAST | IFF_BROADCAST;
		v4->ifa_addr  = (struct sockaddr *)&sin[i];
		v4->ifa_next  = v6;

		*v6 = *v4;
		v6->ifa_addr = (struct sockaddr *)&sin6[i];
		v6->ifa_next = i + 1 < NIFS ? &ifa[(i + 1) * 2] : NULL;
	}

	*out = ifa;
	return 0;
}

void __wrap_freeifaddrs(struct ifaddrs *ifa)
{
	(void)ifa;
}

unsigned int __wrap_if_nametoindex(const char *name)
{
	size_t i;

	for (i = 0; i < NIFS; i++) {
		if (!strcmp(name, ifs[i].name))
			return ifs[i].index;
	}

	errno = ENODEV;
	return 0;
}

char *__wrap_if_indextoname(unsigned int index, char *name)
{
	size_t i;

	for (i = 0; i < NIFS; i++) {
		if (index == ifs[i].index)
			return strcpy(name, ifs[i].name);
	}

	errno = ENXIO;
	return NULL;
}

int __wrap_glob(const char *pattern, int flags, int (*errfunc)(const char *, int), glob_t *gl)
{
	(void)pattern;
	(void)flags;
	(void)errfunc;

	gl->gl_pathc = 0;
	gl->gl_pathv = NULL;

	return GLOB_NOMATCH;
}

FILE *__wrap_fopen(const char *path, const char *mode)
{
	if (!strncmp(path, "/proc/sys/", 10) && strpbrk(mode, "wa+")) {
		errno = EACCES;
		return NULL;
	}

	return __real_fopen(path, mode);
}

void __wrap_syslog(int prio, const char *fmt, ...)
{
	(void)prio;
	(void)fmt;
}

void __wrap_vsyslog(int prio, const char *fmt, va_list ap)
{
	static char buf[512];

	(void)prio;
	vsnprintf(buf, sizeof(buf), fmt, ap);
}

int __wrap_sigaction(int signo, const struct sigaction *act, struct sigaction *old)
{
	if (!fuzz_in_target)
		return __real_sigaction(signo, act, old);

	if (old)
		memset(old, 0, sizeof(*old));

	return 0;
}

int __wrap_timer_create(clockid_t clk, struct sigevent *sev, timer_t *id)
{
	(void)clk;
	(void)sev;

	memset(id, 0, sizeof(*id));
	return 0;
}

int __wrap_timer_settime(timer_t id, int flags, const struct itimerspec *val, struct itimerspec *old)
{
	(void)id;
	(void)flags;
	(void)val;
	(void)old;

	return 0;
}

int __wrap_timer_delete(timer_t id)
{
	(void)id;

	return 0;
}
