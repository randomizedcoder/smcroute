/* postfilter fixtures: finding shapes postfilter.py classifies as false
 * positives, plus the negatives that must stay in review. Expected
 * classifications in fp_expected.json.
 *
 * Functions are external (not static) so clang emits them even though
 * nothing calls them.
 */

#include <stdlib.h>
#include <string.h>

void smclog(int severity, const char *fmt, ...);

/* A defined callee taking const char *: borrIR models the string
 * parameter as possibly mutated. */
void dbg_name(int level, const char *name, const char *value)
{
	smclog(level, "%s %s", name, value);
}

/* ---- E0004: const string into a read-only sink ---- */
void fp_string(void)
{
	dbg_name(7, "iface", "up");
}

/* ---- E0007: correlated guard (free under the same guard) ---- */
int fp_correlated(const char *name, int copy)
{
	char *dup = NULL;

	if (copy)
		dup = strdup(name);
	else
		smclog(7, "no copy");

	if (copy)
		free(dup);

	return 0;
}

/* ---- E0007: the real leak (must stay in review) ---- */
int keep_leak(const char *name, int early)
{
	char *dup = strdup(name);

	if (early)
		return 1; /* leaks: no free on this path */

	free(dup);
	return 0;
}

/* ---- E0007: null/OOM guard, only reachable with the value NULL ---- */
int fp_oom(const char *name, int copy)
{
	char *dup = NULL;

	if (copy)
		dup = strdup(name);
	if (!dup)
		return 1; /* not a leak: dup is NULL here */

	free(dup);
	return 0;
}

/* ---- E0007: ownership moved into a struct handed to a callee ---- */
struct walk {
	int ifindex;
	char *name;
};
void walk_cb(struct walk *w);

int fp_escape(const char *name)
{
	struct walk w;

	w.ifindex = 1;
	w.name = strdup(name);
	walk_cb(&w);
	return 0;
}

/* ---- E0003/E0006: aggregate-field borrow (struct self-copy) ---- */
struct item {
	int a;
	int b;
};
struct holder {
	struct item items[4];
	int n;
};

void fp_aggregate(struct holder *h, struct item *src)
{
	int i;

	for (i = 0; i < 4; i++)
		h->items[i] = src[i];
	h->n = 4;
}

/* ---- E0003/E0006: memmove (defined overlap) ---- */
void fp_memmove(int *buf, int n)
{
	memmove(buf, buf + 1, (n - 1) * sizeof(int));
}
