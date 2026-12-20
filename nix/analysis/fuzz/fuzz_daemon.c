// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Daemon life cycle for the harnesses: fuzz_daemon_init() is
 * start_server() and fuzz_reload() is reload(), both from smcrouted.c,
 * minus what needs root or a peer (privilege drop, PID file, IPC socket,
 * netlink listener, systemd notification).
 */
#include "config.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "conf.h"
#include "iface.h"
#include "mcgroup.h"
#include "mrdisc.h"
#include "mroute.h"
#include "pending.h"
#include "proxy.h"
#include "timer.h"

#include "fuzz_common.h"

extern int do_vifs, cache_tmo, interval, table_id;

static char conf_path[4096];
static int  conf_fd = -1;

static void unlink_conf(void)
{
	unlink(conf_path);
}

int fuzz_in_target;

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	int rc;

	fuzz_in_target = 1;
	rc = fuzz_one(data, size);
	fuzz_in_target = 0;

	return rc;
}

void fuzz_daemon_init(void)
{
	const char *tmp = getenv("TMPDIR");

	signal(SIGPIPE, SIG_IGN);

	snprintf(conf_path, sizeof(conf_path), "%s/smcroute-fuzz-XXXXXX", tmp && *tmp ? tmp : "/tmp");
	conf_fd = mkstemp(conf_path);
	if (conf_fd < 0) {
		perror(conf_path);
		abort();
	}
	atexit(unlink_conf);

	timer_init();
	iface_init();
	pending_init();
	if (mroute_init(table_id, cache_tmo))
		abort();
	mcgroup_init();
	mrdisc_init(interval);
}

void fuzz_reload(const uint8_t *conf, size_t len)
{
	if (ftruncate(conf_fd, 0) || pwrite(conf_fd, conf, len, 0) != (ssize_t)len)
		abort();

	mcgroup_reload_beg();
	mroute_reload_beg();
	pending_clear();

	iface_update();
	conf_read(conf_path, do_vifs);

	mroute_reload_end();
	mcgroup_reload_end();
	proxy_reload_end();
}

uint8_t *fuzz_dup(const uint8_t *data, size_t len)
{
	uint8_t *buf = malloc(len ? len : 1);

	if (!buf)
		abort();
	memcpy(buf, data, len);

	return buf;
}
