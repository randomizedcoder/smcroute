// A field of a freed object is read, with no reassignment in between.
@@
expression E;
identifier fld;
@@
* free(E);
  ... when != E = ...
      when != return ...;
* E->fld
