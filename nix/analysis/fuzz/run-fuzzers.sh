# run-fuzzers: run the smcrouted libFuzzer harnesses, then reproduce and
# group what they found. Installed as bin/run-fuzzers of `nix build .#fuzz`;
# fuzz-run and fuzz-deep run it too. @HARNESSES@, @MAXLENS@ and
# @SYMBOLIZER@ are filled in by ../fuzz.nix.
#
# Environment:
#   FUZZ_TIME       seconds per harness (default 60)
#   FUZZ_WORKDIR    output dir (default: mktemp -d); a second run on the
#                   same dir resumes from the corpus the first one left
#   FUZZ_FORK       libFuzzer -fork jobs per harness (default 1); with
#                   -fork, crashes are recorded and fuzzing continues
#   FUZZ_HARNESSES  space-separated subset (default: all)
#   FUZZ_PARALLEL   1 = run harnesses concurrently (default 1)
#   FUZZ_TIMEOUT    seconds before one input counts as a hang (default 10)
#   FUZZ_PROGRESS   seconds between progress.txt snapshots (default 0: none)
#   FUZZ_REPRO_MAX  crash inputs reproduced per harness (default 200)
#
# The workdir gets, per harness <h>:
#   <h>/corpus  <h>/fuzz.log  <h>/crashes/   (raw inputs from libFuzzer)
#   <h>/distinct/<sig>.input  <h>/distinct/<sig>.txt   one per signature
# and summary.txt, count.txt (crash and hang inputs), distinct.txt (one
# line per distinct signature: harness, known|NEW|flaky, count,
# signature), new_count.txt (distinct signatures not in
# known-findings.txt).  An input that runs clean on its own, e.g. a
# timeout on a loaded host, is flaky ("not reproduced: <kind>") and is
# not counted as new.  slow-unit-* inputs count as hangs.

root="$(cd "$(dirname "$0")/.." && pwd)"
share="$root/share/smcroute-fuzz"
time="${FUZZ_TIME:-60}"
workdir="${FUZZ_WORKDIR:-$(mktemp -d)}"
fork="${FUZZ_FORK:-1}"
parallel="${FUZZ_PARALLEL:-1}"
tmo="${FUZZ_TIMEOUT:-10}"
progress="${FUZZ_PROGRESS:-0}"
repro_max="${FUZZ_REPRO_MAX:-200}"
harnesses="${FUZZ_HARNESSES:-@HARNESSES@}"

export ASAN_SYMBOLIZER_PATH="@SYMBOLIZER@"
export UBSAN_SYMBOLIZER_PATH="@SYMBOLIZER@"
export ASAN_OPTIONS="abort_on_error=1:detect_leaks=0:symbolize=1:allocator_may_return_null=1"
export UBSAN_OPTIONS="halt_on_error=1:abort_on_error=1:print_stacktrace=1:symbolize=1"

maxlens="@MAXLENS@"
max_len() {
	local kv
	for kv in $maxlens; do
		if [ "${kv%%=*}" = "$1" ]; then
			echo "${kv#*=}"
			return
		fi
	done
	echo 4096
}

run_one() {
	local name="$1" dir="$workdir/$1" args=()
	mkdir -p "$dir/corpus" "$dir/crashes"
	cp -n "$share/seeds/$name"/* "$dir/corpus/" 2>/dev/null || true
	if [ -f "$share/$name.dict" ]; then
		args+=("-dict=$share/$name.dict")
	fi
	if [ "$fork" -gt 0 ]; then
		args+=("-fork=$fork" -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1)
	fi
	(cd "$dir" && TMPDIR="$dir" "$root/bin/fuzz_$name" \
		-max_total_time="$time" \
		-max_len="$(max_len "$name")" \
		-rss_limit_mb=0 \
		-timeout="$tmo" \
		-artifact_prefix="$dir/crashes/" \
		-print_final_stats=1 \
		"${args[@]}" \
		"$dir/corpus" >>"$dir/fuzz.log" 2>&1) || true
}

# Last libFuzzer status line of a harness: "#<execs>: cov: ..." in fork
# mode, "#<execs> <event> cov: ..." otherwise.
status_line() {
	grep -aE '^#[0-9]+:? ' "$workdir/$1/fuzz.log" 2>/dev/null | grep -a 'cov:' | tail -1
}

snapshot() {
	local name line
	{
		date -u +'%Y-%m-%dT%H:%M:%SZ'
		for name in $harnesses; do
			line=$(status_line "$name")
			printf '  %-8s %s crash files: %s\n' "$name" "${line:-starting}" \
				"$(find "$workdir/$name/crashes" -type f 2>/dev/null | wc -l)"
		done
	} >"$workdir/progress.txt.tmp"
	mv "$workdir/progress.txt.tmp" "$workdir/progress.txt"
	cat "$workdir/progress.txt" >>"$workdir/progress.log"
}

# The signature of one reproduction: the sanitizer SUMMARY line without
# addresses or columns, plus, for a hang or a bug reported in libc or the
# harness, the first frame in the daemon's own sources.
signature() {
	local summary frame
	summary=$(grep -m1 -aoE 'SUMMARY: .*' "$1" | sed -E 's/0x[0-9a-f]+//g;
		s#/nix/store/[a-z0-9]{32}-[^/ ]*/##g; s#/[^ ]*/((src|lib)/)#\1#g;
		s/(\.[ch]:[0-9]+):[0-9]+/\1/g; s/ +$//')
	frame=$(grep -aoE '^ +#[0-9]+ .* in [A-Za-z0-9_]+ .*(src|lib)/[A-Za-z0-9_]+\.c:[0-9]+' "$1" |
		grep -av '/nix/analysis/fuzz/' | head -1 |
		sed -E 's/^ +#[0-9]+ 0x[0-9a-f]+ in ([A-Za-z0-9_]+) .*((src|lib)\/[A-Za-z0-9_]+\.c:[0-9]+).*/\1 \2/')
	case "$summary" in
	*"${frame#* }"*) frame= ;;
	esac
	echo "${summary:-no SUMMARY}${frame:+ @ $frame}"
}

is_known() {
	local pat
	[ -f "$share/known-findings.txt" ] || return 1
	while IFS= read -r pat; do
		case "$pat" in '' | '#'*) continue ;; esac
		case "$1" in *"$pat"*) return 0 ;; esac
	done <"$share/known-findings.txt"
	return 1
}

echo "Fuzzing for ${time}s each (fork=$fork, parallel=$parallel); workdir=$workdir"
mkdir -p "$workdir"
pids=()
for name in $harnesses; do
	if [ "$parallel" = 1 ]; then
		run_one "$name" &
		pids+=($!)
	else
		run_one "$name"
	fi
done
if [ "$progress" -gt 0 ] && [ "${#pids[@]}" -gt 0 ]; then
	while kill -0 "${pids[@]}" 2>/dev/null; do
		snapshot
		for _ in $(seq "$progress"); do
			kill -0 "${pids[@]}" 2>/dev/null || break
			sleep 1
		done
	done
	snapshot
fi
wait

summary="$workdir/summary.txt"
distinct="$workdir/distinct.txt"
: >"$distinct"
printf '%-8s %8s %12s %6s %6s %8s %6s %9s %4s\n' \
	harness corpus execs cov ft crashes hangs distinct new >"$summary"
for name in $harnesses; do
	dir="$workdir/$name"
	rm -rf "$dir/distinct"
	mkdir -p "$dir/distinct"
	declare -A count=() first=()
	n=0
	while IFS= read -r c; do
		n=$((n + 1))
		[ "$n" -le "$repro_max" ] || break
		out="$dir/distinct/repro.tmp"
		rc=0
		TMPDIR="$dir" "$root/bin/fuzz_$name" -runs=1 -timeout="$tmo" "$c" >"$out" 2>&1 || rc=$?
		if [ "$rc" -eq 0 ]; then
			kind=${c##*/}
			sig="not reproduced: ${kind%%-*}"
		else
			sig=$(signature "$out")
		fi
		key=$(printf '%s' "$sig" | cksum | cut -d' ' -f1)
		count[$key]=$((${count[$key]:-0} + 1))
		if [ -z "${first[$key]:-}" ]; then
			first[$key]=$sig
			cp "$c" "$dir/distinct/$key.input"
			mv "$out" "$dir/distinct/$key.txt"
		fi
	done < <(find "$dir/crashes" -type f | sort)
	rm -f "$dir/distinct/repro.tmp"

	new=0
	for key in "${!first[@]}"; do
		if [ "${first[$key]#not reproduced}" != "${first[$key]}" ]; then
			state=flaky
		elif is_known "${first[$key]}"; then
			state=known
		else
			state=NEW
			new=$((new + 1))
		fi
		printf '%-8s %-5s %5s %s  [%s]\n' "$name" "$state" "${count[$key]}" "${first[$key]}" "$key" >>"$distinct"
	done

	hangs=$(find "$dir/crashes" -type f \( -name 'timeout-*' -o -name 'slow-unit-*' \) | wc -l)
	crashes=$(find "$dir/crashes" -type f ! -name 'timeout-*' ! -name 'slow-unit-*' | wc -l)
	corpus=$(find "$dir/corpus" -type f | wc -l)
	line=$(status_line "$name")
	execs=$(echo "$line" | grep -oE '^#[0-9]+' | tr -d '#')
	cov=$(echo "$line" | grep -oE 'cov: [0-9]+' | tr -dc '0-9')
	ft=$(echo "$line" | grep -oE 'ft: [0-9]+' | tr -dc '0-9')
	printf '%-8s %8s %12s %6s %6s %8s %6s %9s %4s\n' "$name" "$corpus" "${execs:-0}" \
		"${cov:-?}" "${ft:-?}" "$crashes" "$hangs" "${#first[@]}" "$new" >>"$summary"
	unset count first
done

awk 'NR>1 {s+=$6+$7} END {print s+0}' "$summary" >"$workdir/count.txt"
awk 'NR>1 {s+=$9} END {print s+0}' "$summary" >"$workdir/new_count.txt"
cat "$summary"
if [ -s "$distinct" ]; then
	echo
	cat "$distinct"
fi
echo "$workdir"
