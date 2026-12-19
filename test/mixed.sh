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

conf="/tmp/$NM/conf"
sock="/tmp/$NM/sock"

verify()
{
	expected=$1
	shift
	printf '%s\n' "phyint a1 enable" "phyint a2 enable" "$@" > "$conf"
	rc=0
	../src/smcrouted -N -F "$conf" -l info || rc=$?
	[ "$rc" -eq "$expected" ] || FAIL "Expected $expected, got $rc for $*"
}

print "Check each directive independently in verify mode ..."
verify 78 "mgroup from a1 source 10.0.0.9 group ff2e::42"
verify 78 "mroute from a1 source 2001:db8::9 group 232.1.2.3 to a2"
verify 78 "mgroup from a1 group ff2e::/115"
verify 78 "mgroup from a1 group 225.0.0.0/0"
verify 78 "mgroup from a1 source 10.0.0.0/0 group 232.1.2.3"
verify 78 "mgroup from a1 source 10.0.0.0/25 group 232.1.2.0/26"
verify 78 "mgroup from future0 group 225.0.0.0/19"
verify 78 "mroute from future0 source 10.0.0.9 group ff2e::42 to a2"
verify 78 "mroute from a1 source 10.0.0.9/65568 group 232.1.2.3 to a2"
printf '%s\n' "mgroup from a1 group 225.0.0.0/19" > "/tmp/$NM/included"
verify 78 "include /tmp/$NM/included"

# Verify the inclusive limit without performing thousands of kernel joins.
verify 0 "mgroup from a1 group 225.0.0.0/20"
verify 0 "mgroup from a1 group ff2e::/116"
verify 0 "mgroup from a1 source 10.0.0.0/26 group 232.1.2.0/26"
verify 0 "mroute from a1 group 225.0.0.0/8 to a2"
verify 0 "mgroup from future0 group 225.1.2.3"

print "Check daemon replies to IPC commands ..."
verify 0
../src/smcrouted -f "$conf" -n -N -P "/tmp/$NM/pid" -l debug -u "$sock" &
sleep 1

ctl()
{
	timeout 5 ../src/smcroutectl -pu "$sock" "$@"
}

rejected()
{
	message=$1
	shift
	rc=0
	ctl "$@" > "/tmp/$NM/reply" 2>&1 || rc=$?
	[ "$rc" -eq 1 ] || FAIL "Expected rejection, got $rc for $*"
	grep -Fq "$message" "/tmp/$NM/reply" || FAIL "Wrong diagnostic for $*: $(cat "/tmp/$NM/reply")"
}

rejected "address family" add a1 10.0.0.9 ff2e::42 a2
rejected "address family" join a1 2001:db8::9 232.1.2.3
rejected "too wide" join a1 225.0.0.0/19
rejected "too wide" join a1 10.0.0.0/25 232.1.2.0/26
rejected "outbound" add a1 232.1.2.3 a2 lo
ctl show > "/tmp/$NM/routes" || FAIL "Cannot read routes"
if grep -Fq '232.1.2.3' "/tmp/$NM/routes"; then
	FAIL "Rejected command installed a route"
fi
ctl join a1 225.1.2.3 || FAIL "Valid join failed"
ctl leave a1 225.1.2.3 || FAIL "Valid leave failed"

print "Check that batch mode continues on the next line ..."
printf '\0\nversion\n' | ../src/smcroutectl -b > "/tmp/$NM/version" || FAIL "Batch command failed"
grep -q 'SMCRoute v' "/tmp/$NM/version" || FAIL "Batch skipped version"

OK
