"""Classify borrIR findings whose shapes are known false positives on C.

Ported from FRR's nix/analysis/borrir/postfilter.py, where each shape was
proved a false positive by adjudicating a full-tree run by hand.

classify() returns None for a finding that must stay in the review queue,
or a reason string for one of the known-FP shapes. The rules key on
IR-observable features (operands, callees, secondary borrows), never on
function names, so they keep working as the tree moves. Anything
unrecognized stays for review.
"""

import re

from ownership import split_args

# E0004: const globals handed to callees that only read or store them.
# Empty until a finding in this tree is adjudicated as one; add the callee
# with the file and reason, as FRR does.
REGISTRATION_SINKS = set()


def _tok(c):
    """Regex for one IR identifier token: `%10` must not match inside
    `%.065` or `%100`, and `%` has no word boundary of its own."""
    return rf"(?<![\w.]){re.escape(c)}(?![\w.])"


def classify(d, ir, rules):
    """d: borrir diagnostic; ir: the annotated .ll text; rules: loaded
    ownership rules. Returns None (review) or a reason string."""
    code = d.get("code")
    span = (d.get("span") or {}).get("text", "").strip()
    fn = (d.get("function") or "").lstrip("@")
    secs = d.get("secondary") or []
    sec_all = " ".join((s.get("message") or "") + " "
                       + (s.get("span") or {}).get("text", "") for s in secs)
    if code == "E0004":
        return _e0004(d.get("message", ""), fn, span, sec_all)
    if code in ("E0003", "E0006"):
        return _aggregate(span, sec_all)
    if code == "E0007":
        return _e0007(d, ir, rules)
    if code == "W0001":
        # provenance lost via inttoptr: pointer-int round trips;
        # informational, nothing to fix
        return "inttoptr provenance note (informational)"
    return None


def _e0004(msg, fn, span, sec_all):
    m = re.search(r"immutable borrow `(\S+)`", msg)
    operand = m.group(1) if m else ""
    # const string literals and __func__ globals into variadic
    # printf-family sinks, strlcat/strncpy const sources, and the
    # phis/selects of them (snprintf format pieces).
    if operand.startswith(("@.str", "@__func__")) or "@.str" in sec_all \
            or "@__func__" in sec_all:
        return "const string literal or __func__ into a read-only sink"
    callee = re.search(r"call \S+ @(\w+)\(", span)
    if callee and callee.group(1) in REGISTRATION_SINKS and operand.startswith("@"):
        return "const global handed to a read-only registration/sink callee"
    if "byval(" in span and operand.startswith("%") \
            and re.search(_tok(operand), span):
        return "byval struct copy (value, not reference, semantics)"
    return None


def _aggregate(span, sec_all):
    """E0003/E0006: the conflicting borrow is a getelementptr into an
    aggregate: parent + embedded-field access, array cursors, struct
    self-copies -- the C nested-aggregate idiom."""
    callee = re.search(r"call \S+ @(llvm\.)?(memcpy|memmove|memset)(\.\w+)*\(", span)
    if callee:
        if callee.group(2) == "memmove":
            return "memmove: overlap defined by the standard (compaction)"
        return None  # memcpy overlap is the one shape worth reading by hand
    if "getelementptr" in sec_all:
        return "aggregate-field borrow (parent + embedded / cursor / self-copy)"
    return None


# ---- E0007: leak-at-return, refuted by CFG path reasoning ----

LABEL = re.compile(r"^(\d+|\w+):")
BR = re.compile(r"^br (?:label %(?P<l>\w+)|i1 (?P<c>%\w+), "
                r"label %(?P<t>\w+), label %(?P<f>\w+))")
SWITCH = re.compile(r"^switch \S+ (%\w+), label %(\w+) \[")
TERM = ("br ", "ret ", "switch ", "unreachable", "indirectbr")


class FnIr:
    """Blocks (label -> instructions + terminator) of one IR function.

    lineno fields are 1-based indexes into the whole .ll, matching
    borrIR's span.line."""

    def __init__(self, ir, name):
        pat = re.compile(rf"define .*@{re.escape(name)}\(")
        start = next((i for i, l in enumerate(ir) if pat.match(l)), None)
        if start is None:
            raise KeyError(name)
        end = start
        while not ir[end].startswith("}"):
            end += 1
        self.blocks, self.order = {}, []
        cur, curins = "__entry__", []
        self.blocks[cur] = {"ins": curins, "term": ""}
        self.order.append(cur)
        for off, l in enumerate(ir[start + 1: end]):
            if LABEL.match(l):
                if cur is not None:
                    self.blocks[cur]["ins"] = curins
                cur = LABEL.match(l).group(1)
                curins = []
                self.blocks[cur] = {"ins": curins, "term": ""}
                self.order.append(cur)
            elif l.lstrip().startswith(TERM):
                curins.append((start + 2 + off, l))
                self.blocks[cur]["term"] = l.lstrip()
                self.blocks[cur]["ins"] = list(curins)
                cur, curins = None, []
            elif cur is not None:
                curins.append((start + 2 + off, l))
        if cur is not None:
            self.blocks[cur]["ins"] = curins
        if not self.blocks["__entry__"]["ins"] and len(self.order) > 1:
            del self.blocks["__entry__"]  # function body starts with a label
            self.order = self.order[1:]

    def block_of(self, line):
        for b in self.order:
            if any(li == line for li, _ in self.blocks[b]["ins"]):
                return b
        return None

    def ins(self):
        for b in self.order:
            for li, l in self.blocks[b]["ins"]:
                yield li, l, b

    def defn(self, name):
        return next((l for li, l, b in self.ins()
                     if l.lstrip().startswith(f"{name} = ")), None)

    def root(self, name, depth=0):
        """The value a branch condition aliases, so correlated guards that
        compare under different SSA names share one fact:
          - zext/trunc chains (bool parameters get widened and narrowed
            per use);
          - an icmp of SSA values: `if (x)` on an int emits a fresh
            `icmp ne i32 %x, 0` per test, and two icmps with the same
            predicate and (rooted) operands always agree, since SSA
            values do not change. Loads are separate values, so a
            re-read of memory is never unified."""
        for _ in range(8):
            d = self.defn(name) or ""
            m = re.match(rf"\s*{re.escape(name)} = (?:zext|trunc) \w+ (%[\w.]+) to \w+", d)
            if m:
                name = m.group(1)
                continue
            m = re.match(rf"\s*{re.escape(name)} = icmp (\w+) (\w+) ([^,\s]+), ([^,\s]+)", d)
            if m and depth < 8:
                a, b = (self.root(o, depth + 1) if o.startswith("%") else o
                        for o in m.group(3, 4))
                return f"icmp {m.group(1)} {m.group(2)} {a}, {b}"
            return name
        return name


def _succs(term):
    """[(cond-or-None, outcome, label)] for a terminator; None = give up."""
    if term.startswith("unreachable"):
        return []
    m = BR.match(term)
    if m:
        if m.group("l"):
            return [(None, None, m.group("l"))]
        return [(m.group("c"), True, m.group("t")), (m.group("c"), False, m.group("f"))]
    m = SWITCH.match(term)
    if m:
        return [(None, None, l) for l in re.findall(r"label %(\w+)", term)]
    if term.startswith("ret ") or term.startswith("indirectbr"):
        return [] if term.startswith("ret ") else None
    return None


def _e0007(d, ir, rules):
    """Refute `owned allocation leaks at return` when the CFG proves the
    free, an escape, or the null path. Returns None when a real leak path
    (allocation live, unconsumed, to the return) stays possible."""
    lines = ir if isinstance(ir, list) else ir.split("\n")
    m = re.search(r"owned allocation `(%\S+)` leaks", d.get("message", ""))
    alloc = next((s for s in d.get("secondary") or []
                  if "acquired here" in (s.get("message") or "")), None)
    if not m or not alloc or not d.get("span"):
        return None
    value, alloc_line, ret_line = m.group(1), alloc["span"]["line"], d["span"]["line"]
    try:
        fn = FnIr(lines, (d.get("function") or "").lstrip("@"))
    except (KeyError, IndexError, RecursionError):
        return None
    b_alloc, b_ret = fn.block_of(alloc_line), fn.block_of(ret_line)
    if b_alloc is None or b_ret is None:
        return None

    # the value chain: the allocation plus the phis/selects/bitcasts of it
    chain, changed = {value}, True
    while changed:
        changed = False
        for li, l, b in fn.ins():
            dm = re.match(r"\s*(%[\w.]+) = (?:phi|select|bitcast|ptrtoint)\b", l)
            if dm and dm.group(1) not in chain \
                    and any(re.search(_tok(c), l) for c in chain):
                chain.add(dm.group(1))
                changed = True

    def hits(l):
        return any(re.search(_tok(c), l) for c in chain)

    # consuming uses: ownership-rule frees, stores into aggregates, and
    # escapes to callees that do not borrow the argument
    consumes = set()
    for li, l, b in fn.ins():
        if li == alloc_line or not hits(l):
            continue
        if re.match(r"\s*(?:%\S+ = )?(?:tail |musttail |notail )?call ", l):
            callee = re.search(r"@(\w+)\(", l)
            rule = callee and next(
                (r for r in rules if r["re"].match(callee.group(1))), None)
            args, _ = callee and split_args(l, callee.end()) or (None, 0)
            if not callee or args is None:
                continue
            for i, a in enumerate(args):
                if not hits(a):
                    continue
                if rule and rule.get("frees") == i:
                    consumes.add(li)  # definite free
                elif rule and (rule.get("borrows") == "all"
                               or i in rule.get("borrows", [])):
                    pass  # callee only reads it
                else:
                    consumes.add(li)  # escape: the callee may keep or free it
        elif l.lstrip().startswith("store "):
            consumes.add(li)  # stored into an aggregate
    # null guards: branches on an icmp eq/ne of the chain against null
    guard_cond = {}
    for b in fn.order:
        bm = re.match(r"br i1 (%\w+),", fn.blocks[b]["term"] or "")
        if not bm:
            continue
        dl = fn.defn(bm.group(1)) or ""
        if "null" in dl and hits(dl):
            guard_cond[bm.group(1)] = "eq" if " eq " in dl else "ne"

    # DFS from the entry; consumption counting starts at the allocation.
    # Only paths that actually reach the allocation can leak it; a return
    # reached only without it (the value is NULL there) is not evidence.
    # Branch facts are keyed on the resolved root, so a guard re-tested
    # under a different SSA name (zext/trunc of a bool parameter) still
    # prunes the infeasible edge.
    LIMIT = 20000
    seen, ret_states = set(), []
    stack = [(fn.order[0], {}, False, False, False)]
    while stack:
        b, facts, cons, null, passed = stack.pop()
        key = (b, cons, null, passed, tuple(sorted(facts.items())))
        if key in seen:
            continue
        seen.add(key)
        if len(seen) > LIMIT:
            return None  # too entangled: leave for review
        for li, l in fn.blocks[b]["ins"]:
            if (b != b_alloc or li > alloc_line) and li in consumes:
                cons = True
        if b == b_alloc:
            passed = True
        if b == b_ret:
            if passed:
                ret_states.append((cons, null))
            continue
        succs = _succs(fn.blocks[b]["term"])
        if succs is None:
            return None
        for cond, outcome, nb in succs:
            if nb not in fn.blocks:
                continue
            root = cond and fn.root(cond) or cond
            if root and root in facts and facts[root] != outcome:
                continue  # contradicts a branch already taken: infeasible
            nf = dict(facts)
            if root:
                nf[root] = outcome
            nulled = null or (cond is not None and (
                (guard_cond.get(cond) == "eq" and outcome)
                or (guard_cond.get(cond) == "ne" and not outcome)))
            stack.append((nb, nf, cons, nulled, passed))

    if not ret_states:
        return "return is not reachable from the allocation (early exit past it)"
    if all(c or n for c, n in ret_states):
        if all(n for _, n in ret_states):
            return "only reachable with the value NULL (OOM/null guard)"
        return ("freed, escaped or NULL on every path from the allocation "
                "(correlated guard or consuming callee)")
    return None
