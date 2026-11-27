"""Cross-item record substitution.  Pre-run brief 08, 2026-11-26 (formal argument §1a).

One store, two items X and Y, six accepted events each by one custodian. Keys and holder secrets
are erased before each case; the writer recomputes only what needs no key. chain.py is imported
and never changed. Reports readings against the brief's predictions; asserts only the control.

Run: python -I -B analysis/custody_sim/test_cross_item_substitution.py
"""

from __future__ import annotations

import copy
import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from custody_sim.chain import GENESIS_LINK, CustodyChain  # noqa: E402

SEED, X, Y, N = 20261117, "ITEM-X", "ITEM-Y", 6


def store():
    c = CustodyChain(seed=SEED)
    c.recognise_issuer("ISS-1")
    c.issue_credential("CRED-1", "ISS-1", "any", {"actions": "seize,transfer,examine,store"}, 0)
    for item in (X, Y):
        c.register_item(item, 0, "scene")
    for t in range(N):
        for item in (X, Y):
            c.handle(item, "CRED-1", "transfer", "%s-p%d" % (item, t), t + 1)
    return c


def erase(c):
    c._signing.clear()
    c._holder_keys.clear()


def relink(ev, start):
    prev = ev[start - 1].chain_link if start else GENESIS_LINK
    for e in ev[start:]:
        e.chain_link = hashlib.sha256(prev + e.event_digest + (e.attribution_proof or b"")).digest()
        prev = e.chain_link


def fabricate(template, n):
    e = copy.deepcopy(template)
    e.event_id, e.place = "evt-9%05d" % n, "fabricated"
    e.outcome, e.refusal_reason = "refused", "unknown credential"
    e.holder_binding = e.attribution_proof = None
    e.event_digest = hashlib.sha256(e.canonical()).digest()
    return e


def read(label, c, expect):
    r = c.verify_record(X, {k: v.public_key for k, v in c.credentials.items()})
    ev = c.events[X]
    hops = sum(c.verify_hop(X, i, "CRED-1") for i in range(len(ev)))
    foreign = sum(e.item_id != X for e in ev)
    got = "ESCAPES" if r["ok"] else "detected"
    if expect == "verifies":
        got = "verifies" if r["ok"] else "FAILS"
    print("  %-62s ok=%-5s integrity=%-5s n=%d attributed=%d no_key=%d hops=%d/%d item_id!=X:%d  expect %-8s -> %s%s"
          % (label, r["ok"], r["integrity"], len(ev), r["attributed_count"], r["no_key_verifies_count"], hops,
             len(ev), foreign, expect, got, "" if got == expect else "   *** DIFFERS ***"))
    return got == expect


def main():
    before = hashlib.sha256((HERE / "chain.py").read_bytes()).hexdigest()
    print("chain.py sha256", before)
    results = []

    c = store(); erase(c)
    results.append(read("0 control: X untouched", c, "verifies"))

    c = store(); erase(c)
    c.events[X] = copy.deepcopy(c.events[Y])
    results.append(read("1 X replaced by all of Y's record", c, "ESCAPES"))

    c = store(); erase(c)
    c.events[X] = copy.deepcopy(c.events[Y][:3])
    results.append(read("2 X replaced by Y's first three events", c, "ESCAPES"))

    c = store(); erase(c)
    ev = copy.deepcopy(c.events[Y][:3])
    ev += [fabricate(ev[-1], 1), fabricate(ev[-1], 2)]
    relink(ev, 3)
    c.events[X] = ev
    results.append(read("3 as 2, plus two fabricated unsigned refusals", c, "ESCAPES"))

    c = store(); erase(c)
    ev = copy.deepcopy(c.events[X][:2]) + copy.deepcopy(c.events[Y][2:])
    relink(ev, 2)
    c.events[X] = ev
    results.append(read("4 splice: X events 0-1, then Y events 2-5, relinked", c, "detected"))

    c = store(); erase(c)
    ev = copy.deepcopy(c.events[Y])
    for e in ev:
        e.item_id = X
        e.event_digest = hashlib.sha256(e.canonical()).digest()
    relink(ev, 0)
    c.events[X] = ev
    results.append(read("5 as 1, item_id rewritten to X, digests and links recomputed", c, "detected"))

    print("chain.py unchanged:", before == hashlib.sha256((HERE / "chain.py").read_bytes()).hexdigest())
    print("RESULT: %d of %d readings as predicted" % (sum(results), len(results)))


if __name__ == "__main__":
    main()
