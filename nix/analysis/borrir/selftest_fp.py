"""Post-filter selftest, two parts:

1. The fixture file: fp_cases.c through check.py --files must produce the
   classifications in fp_expected.json ("fp" = every finding of the
   function classified, "keep" = in review.txt, "none" = no finding).

2. Synthetic diagnostics over hand-written IR, for the shapes borrIR's
   own modeling does not reproduce in a small file (byval copies,
   aggregate-field borrows, the memcpy carve-out, OOM guards,
   unreachable leak returns).

usage: selftest_fp.py EXPECTED_JSON OUTDIR
"""

import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ownership  # noqa: E402
import postfilter  # noqa: E402

bad = 0


def check(desc, ok):
    global bad
    bad += not ok
    print(f"{'PASS' if ok else 'FAIL'}  {desc}")


def diag(code, message, function, line, text, acquired=None, secs=()):
    d = {"code": code, "message": message, "function": function,
         "span": {"line": line, "text": text}, "secondary": []}
    if acquired:
        d["secondary"].append({"message": f"`{acquired[0]}` (owned heap allocation) acquired here",
                               "span": {"line": acquired[1], "text": acquired[2]}})
    for m, t in secs:
        d["secondary"].append({"message": m, "span": {"line": 1, "text": t}})
    return d


def ir_find(ir, needle):
    return next(i + 1 for i, l in enumerate(ir) if needle in l)


RULES = ownership.load_rules(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                          "ownership.json"))


def one(desc, d, ir, want):
    got = postfilter.classify(d, ir, RULES)
    ok = (got is None and want is None) or (want and got and want in got)
    check(f"{desc}: {got!r}", ok)


def synthetic():
    # byval struct copy
    one("byval copy",
        diag("E0004", "cannot mutate through immutable borrow `%1`", "iter_copy", 3,
             "  call void @iter_next(ptr %0, ptr byval(%struct.inet_iter) align 8 %1)"),
        ["define void @iter_copy(ptr %0) {"], "byval struct copy")

    # aggregate-field borrow (struct self-copy)
    one("aggregate-field borrow",
        diag("E0003", "cannot borrow `%12` as mutable because it is already borrowed as immutable",
             "iface_copy", 5, "  %17 = getelementptr inbounds nuw %struct.iface, ptr %12, i32 0, i32 0",
             secs=[("prior borrow `%14` created here",
                    "  %14 = getelementptr inbounds nuw [4 x %struct.item], ptr %12, i64 0, i64 %13")]),
        ["define void @iface_copy(ptr %12) {"], "aggregate-field borrow")

    # memcpy with a GEP secondary stays in review
    one("memcpy overlap stays in review",
        diag("E0003", "mutable aliasing violation in call to `@llvm.memcpy.p0.p0.i64`",
             "frame", 4, "  call void @llvm.memcpy.p0.p0.i64(ptr %1, ptr %2, i64 16, i1 false)",
             secs=[("prior borrow `%3` created here",
                    "  %3 = getelementptr inbounds nuw %struct.buf, ptr %0, i32 0, i32 2")]),
        ["define void @frame(ptr %0) {"], None)

    # memmove is defined overlap
    one("memmove",
        diag("E0006", "cannot mutate `%0` while `%0` is borrowed by `%3`", "compact", 2,
             "  call void @llvm.memmove.p0.p0.i64(ptr %0, ptr %1, i64 8, i1 false)"),
        ["define void @compact(ptr %0, ptr %1) {"], "memmove")

    # W0001: informational provenance notes
    one("W0001 inttoptr",
        diag("W0001", "pointer provenance lost via `inttoptr`", "ptr_hash", 2,
             "  %2 = inttoptr i64 %0 to ptr"),
        ["define ptr @ptr_hash(i64 %0) {"], "inttoptr provenance")

    # E0007: OOM guard -- the flagged return is only reachable when the
    # value is NULL
    ir = ["define i32 @oom(ptr %name) {",
          "entry:",
          "  %j = call ptr @strdup(ptr %name)",
          "  %c = icmp eq ptr %j, null",
          "  br i1 %c, label %oom, label %ok",
          "oom:",
          "  ret i32 1",
          "ok:",
          "  ret i32 0",
          "}"]
    one("null/OOM guard",
        diag("E0007", "owned allocation `%j` leaks at function return", "oom",
             ir_find(ir, "ret i32 1"), "  ret i32 1",
             acquired=("%j", ir_find(ir, "@strdup"),
                       "  %j = call ptr @strdup(ptr %name)")),
        ir, "NULL")

    # E0007: leak return not reachable from the allocation (goto out past it)
    ir = ["define i32 @unreach(i1 %bad, ptr %name) {",
          "entry:",
          "  br i1 %bad, label %out, label %alloc",
          "out:",
          "  ret i32 1",
          "alloc:",
          "  %j = call ptr @strdup(ptr %name)",
          "  ret i32 0",
          "}"]
    one("unreachable from the allocation",
        diag("E0007", "owned allocation `%j` leaks at function return", "unreach",
             ir_find(ir, "ret i32 1"), "  ret i32 1",
             acquired=("%j", ir_find(ir, "@strdup"),
                       "  %j = call ptr @strdup(ptr %name)")),
        ir, "not reachable")

    # E0007: correlated guard -- free under the same condition as the alloc
    ir = ["define i32 @corr(i1 %uj, ptr %name) {",
          "entry:",
          "  br i1 %uj, label %alloc, label %text",
          "alloc:",
          "  %j = call ptr @strdup(ptr %name)",
          "  br label %join",
          "text:",
          "  br label %join",
          "join:",
          "  %.0 = phi ptr [ %j, %alloc ], [ null, %text ]",
          "  br i1 %uj, label %free, label %end",
          "free:",
          "  call void @free(ptr %.0)",
          "  br label %end",
          "end:",
          "  ret i32 0",
          "}"]
    one("correlated guard",
        diag("E0007", "owned allocation `%j` leaks at function return", "corr",
             ir_find(ir, "ret i32 0"), "  ret i32 0",
             acquired=("%j", ir_find(ir, "@strdup"),
                       "  %j = call ptr @strdup(ptr %name)")),
        ir, "every path")

    # E0007: correlated int guard -- `if (x)` twice emits two icmps of
    # the same argument; they must share one branch fact
    ir = ["define i32 @corr_int(i32 %x, ptr %name) {",
          "entry:",
          "  %c1 = icmp ne i32 %x, 0",
          "  br i1 %c1, label %alloc, label %join",
          "alloc:",
          "  %j = call ptr @strdup(ptr %name)",
          "  br label %join",
          "join:",
          "  %.0 = phi ptr [ %j, %alloc ], [ null, %entry ]",
          "  %c2 = icmp ne i32 %x, 0",
          "  br i1 %c2, label %free, label %end",
          "free:",
          "  call void @free(ptr %.0)",
          "  br label %end",
          "end:",
          "  ret i32 0",
          "}"]
    one("correlated int guard (two icmps of one value)",
        diag("E0007", "owned allocation `%j` leaks at function return", "corr_int",
             ir_find(ir, "ret i32 0"), "  ret i32 0",
             acquired=("%j", ir_find(ir, "@strdup"),
                       "  %j = call ptr @strdup(ptr %name)")),
        ir, "every path")

    # E0007: the same test on two loads of memory is not unified -- a
    # store in between may change it -- so the finding stays in review
    ir = ["define i32 @corr_load(ptr %p, ptr %name) {",
          "entry:",
          "  %v1 = load i32, ptr %p",
          "  %c1 = icmp ne i32 %v1, 0",
          "  br i1 %c1, label %alloc, label %join",
          "alloc:",
          "  %j = call ptr @strdup(ptr %name)",
          "  br label %join",
          "join:",
          "  %.0 = phi ptr [ %j, %alloc ], [ null, %entry ]",
          "  %v2 = load i32, ptr %p",
          "  %c2 = icmp ne i32 %v2, 0",
          "  br i1 %c2, label %free, label %end",
          "free:",
          "  call void @free(ptr %.0)",
          "  br label %end",
          "end:",
          "  ret i32 0",
          "}"]
    one("re-loaded guard stays in review",
        diag("E0007", "owned allocation `%j` leaks at function return", "corr_load",
             ir_find(ir, "ret i32 0"), "  ret i32 0",
             acquired=("%j", ir_find(ir, "@strdup"),
                       "  %j = call ptr @strdup(ptr %name)")),
        ir, None)

    # E0007: a clean leak path stays in review
    ir = ["define i32 @leak(i1 %e, ptr %name) {",
          "entry:",
          "  %j = call ptr @strdup(ptr %name)",
          "  br i1 %e, label %early, label %ok",
          "early:",
          "  ret i32 1",
          "ok:",
          "  call void @free(ptr %j)",
          "  ret i32 0",
          "}"]
    one("real leak path stays in review",
        diag("E0007", "owned allocation `%j` leaks at function return", "leak",
             ir_find(ir, "ret i32 1"), "  ret i32 1",
             acquired=("%j", ir_find(ir, "@strdup"),
                       "  %j = call ptr @strdup(ptr %name)")),
        ir, None)


def fixtures(expected_path, outdir):
    rows = json.load(open(expected_path))
    report = open(os.path.join(outdir, "report.txt")).read().splitlines()
    fp = {re.sub(r" \[fp: .*\]$", "", l)
          for l in open(os.path.join(outdir, "fp.txt")).read().splitlines()}
    review = set(open(os.path.join(outdir, "review.txt")).read().splitlines())
    byfn = {}
    for l in report:
        m = re.search(r"\(in (\w+)\) \[\w+\]$", l)
        if m:
            byfn.setdefault(m.group(1), []).append(l)
    for r in rows:
        lines = byfn.pop(r["function"], [])
        if r["expect"] == "none":
            check(f"{r['description']}: no findings", not lines)
        elif r["expect"] == "fp":
            check(f"{r['description']}: classified",
                  lines and all(l in fp for l in lines))
        else:
            check(f"{r['description']}: kept for review",
                  lines and all(l in review for l in lines))
    for fn in byfn:
        check(f"unexpected findings in {fn}", False)


def main():
    synthetic()
    fixtures(sys.argv[1], sys.argv[2])
    print(f"selftest_fp: {bad} failures")
    sys.exit(bool(bad))


if __name__ == "__main__":
    main()
