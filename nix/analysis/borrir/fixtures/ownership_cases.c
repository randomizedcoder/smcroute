/* One function per row of expected.json. The idioms are the ones the tree
 * uses: plain malloc/calloc/strdup/free, realloc, lines from fparseln(),
 * objects handed to a list, and strings only passed to smclog(). */
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern void smclog(int severity, const char *fmt, ...);
extern char *fparseln(FILE *fp, size_t *len, size_t *lineno, const char delim[3], int flags);

struct node { struct node *next; char *name; int val; };
extern struct node *head;

int m_use_after_free(void) { int *p = malloc(4); if (!p) return 0; free(p); return *p; }
void m_double_free(void) { int *p = malloc(4); free(p); free(p); }
int m_leak(int bad) { int *p = malloc(4); if (!p) return 1; if (bad) return 1; free(p); return 0; }
void m_safe(void) { int *p = malloc(4); if (p) *p = 1; free(p); }

int c_leak(int bad) { struct node *n = calloc(1, sizeof(*n)); if (!n) return 1; if (bad) return 1; free(n); return 0; }
void c_handoff(void) { struct node *n = calloc(1, sizeof(*n)); if (!n) return; n->next = head; head = n; }
int c_use_after_free(void) { struct node *n = calloc(1, sizeof(*n)); if (!n) return 0; free(n); return n->val; }

void s_null_owns_nothing(const char *s) { char *d = strdup(s); if (!d) return; free(d); }
void s_logged_leak(const char *s) { char *d = strdup(s); smclog(3, "%s", d); }
void s_stored(struct node *n, const char *s) { n->name = strdup(s); }

int r_old_pointer(void) { int *p = malloc(4); int *q = realloc(p, 8); int r = p ? *p : 0; free(q); return r; }

size_t l_leak(FILE *fp, int bad) { char *line = fparseln(fp, NULL, NULL, NULL, 0); size_t n; if (!line) return 0; if (bad) return 1; n = strlen(line); free(line); return n; }
size_t l_safe(FILE *fp) { char *line = fparseln(fp, NULL, NULL, NULL, 0); size_t n; if (!line) return 0; n = strlen(line); free(line); return n; }

int *stack_escape(void) { int x = 0; return &x; }
