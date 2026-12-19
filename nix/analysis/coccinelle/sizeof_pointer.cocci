// sizeof() of a pointer used as the length of what it points to.
@@
type T;
T *p;
expression E;
@@
(
* memset(p, E, sizeof(p))
|
* memcpy(p, E, sizeof(p))
|
* memcpy(E, p, sizeof(p))
|
* memcmp(p, E, sizeof(p))
|
* strlcpy(p, E, sizeof(p))
|
* snprintf(p, sizeof(p), ...)
)
