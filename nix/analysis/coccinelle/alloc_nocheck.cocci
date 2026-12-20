// An allocation whose result is dereferenced with no NULL test in between.
@@
expression x;
identifier fld;
identifier alloc = {malloc, calloc, realloc, strdup, strndup};
@@
* x = alloc(...);
  ... when != x == NULL
      when != x != NULL
      when != !x
      when != (x)
      when != x = ...
* x->fld
