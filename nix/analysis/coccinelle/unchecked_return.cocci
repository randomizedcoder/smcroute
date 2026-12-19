// A call that can fail, used as a statement: its result is dropped.
@@
identifier f = {read, write, send, sendto, sendmsg, recv, recvfrom, setsockopt,
                bind, listen, connect, chown, fchown, chmod, fchmod, chdir,
                setuid, setgid, setgroups, initgroups, unlink, rename, fcntl,
                ioctl, sigaction, pipe, dup2, ftruncate, asprintf};
@@
* f(...);
