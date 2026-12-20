// p = realloc(p, n): the block leaks when realloc() fails.
@@
expression P, N;
@@
* P = realloc(P, N);
