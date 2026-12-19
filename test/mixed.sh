#!/bin/sh
# Regression tests for the analysis findings B1-B4: a source and group
# of different address families, and joined ranges wider than
# INET_RANGE_MAX, must be rejected without aborting or hanging the
# daemon, and smcroutectl -b must survive a line with only a NUL byte.

# shellcheck source=/dev/null
. "$(dirname "$0")/lib.sh"

print "Creating world ..."
topo basic
ip addr add 10.0.0.1/24  dev a1
ip addr add 20.0.0.1/24  dev a2
ip addr add 2001:1::1/64 dev a1
ip addr add 2001:2::1/64 dev a2
ip -br a

print "Phase 1: Verify rejects mixed families and wide ranges ..."
cat <<EOF > "/tmp/$NM/conf"
phyint a1 enable
phyint a2 enable

mgroup from a1 source 10.0.0.9 group ff2e::42
mroute from a1 source 10.0.0.9 group ff2e::42 to a2
mgroup from a1 group 225.1.0.0/8
EOF
cat "/tmp/$NM/conf"

../src/smcrouted -N -F "/tmp/$NM/conf" -l info
rc=$?
echo "Return code: $rc"
[ $rc -eq 78 ] || FAIL "Expected rc 78, got $rc"

print "Phase 2: Daemon survives mixed-family and wide IPC commands ..."
cat <<EOF > "/tmp/$NM/conf"
phyint a1 enable
phyint a2 enable
EOF
../src/smcrouted -f "/tmp/$NM/conf" -n -N -P "/tmp/$NM/pid" -l debug -u "/tmp/$NM/sock" &
sleep 1

# B1: source and group of different address families
../src/smcroutectl -u "/tmp/$NM/sock" add a1 10.0.0.9 ff2e::42 a2 && FAIL "Mixed-family add was accepted"

# B2: a /8 range is 16M groups, one kernel call each
../src/smcroutectl -u "/tmp/$NM/sock" join a1 225.1.0.0/8 && FAIL "Wide group range was accepted"

# B2: the product of source and group ranges is capped too
../src/smcroutectl -u "/tmp/$NM/sock" join a1 10.0.0.0/24 225.1.2.0/24 && FAIL "Wide (source,group) range was accepted"

print "Phase 3: Daemon still answers IPC ..."
../src/smcroutectl -u "/tmp/$NM/sock" show || FAIL "Daemon no longer answers"

print "Phase 4: Batch mode survives a NUL byte ..."
printf '\0\n' | timeout 10 ../src/smcroutectl -b -u "/tmp/$NM/sock"
[ $? -eq 0 ] || FAIL "smcroutectl -b failed on NUL byte"

kill "$(cat "/tmp/$NM/pid")" 2>/dev/null

OK
