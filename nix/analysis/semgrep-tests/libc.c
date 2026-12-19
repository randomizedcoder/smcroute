/* Fixture for the memory and generic libc rules. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>

void smclog(int severity, const char *fmt, ...);

void strings(char *d, const char *s, size_t n)
{
	// ruleid: unsafe-sprintf
	sprintf(d, "%s", s);
	// ok: unsafe-sprintf
	snprintf(d, n, "%s", s);
	// ruleid: unsafe-strcpy-strcat
	strcpy(d, s);
	// ruleid: unsafe-strcpy-strcat
	strcat(d, s);
	// ok: unsafe-strcpy-strcat
	strlcpy(d, s, n);
	// ruleid: strncpy-usage
	strncpy(d, s, n);
	// ruleid: strtok-usage
	strtok(d, " ");
	// ok: strtok-usage
	strsep(&d, " ");
}

void accumulate(char *buf, size_t size, int a, int b)
{
	size_t off = 0;

	// ruleid: snprintf-accumulate-offset
	off += snprintf(buf + off, size - off, "%d", a);
	// ok: snprintf-accumulate-offset
	snprintf(buf, size, "%d", b);
}

void formats(const char *user, int n)
{
	// ruleid: potential-format-string
	printf(user);
	// ok: potential-format-string
	printf("%s", user);
	// ruleid: potential-format-string
	smclog(LOG_ERR, user);
	// ok: potential-format-string
	smclog(LOG_ERR, "%s", user);
	// ruleid: potential-format-string
	syslog(LOG_ERR, user);
	// ruleid: atoi-usage
	n = atoi(user);
	// ok: atoi-usage
	n = (int)strtol(user, NULL, 10);
}

void memory(size_t n, const char *cmd)
{
	char *p = malloc(n);
	char *t;
	struct holder { int a, b; } *h;

	// ruleid: realloc-self-assign
	p = realloc(p, n * 2);
	// ok: realloc-self-assign
	t = realloc(p, n * 4);
	// ruleid: sizeof-pointer-in-alloc
	h = malloc(sizeof(h));
	// ok: sizeof-pointer-in-alloc
	h = malloc(sizeof(*h));
	// ruleid: alloca-usage
	t = alloca(n);
	// ruleid: shell-command-execution
	system(cmd);
	// ruleid: insecure-temp-file
	mktemp(p);
	// ok: insecure-temp-file
	mkstemp(p);
}

void asserts(int x, int y)
{
	// ruleid: assert-side-effect
	assert(x++ < y);
	// ok: assert-side-effect
	assert(x < y);
}
