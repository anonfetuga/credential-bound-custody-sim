"""Boundary cases for the signed-link construction.  Pre-run brief 06, 2026-11-26.

Tests the review's residual claim (notes/CHAIN-FIX-REVIEW-2026-11-26.md): after A, B' and C, an
alteration is detected wherever a signed event follows it, and escapes only when it is confined
to the suffix after the last signed event, or when an insider re-signs a suffix whose signed events
are all their own.

Every case erases the secrets the attacker does not hold, alters the store, and recomputes what
needs no key: digests and links, SHA-256(prev || digest || proof). chain.py is imported and not
changed. Reports readings against the expectation fixed in brief 06; asserts only the baselines.

Run: python -I -B analysis/custody_sim/test_signed_link_cases.py
"""

from __future__ import annotations

import copy
import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from custody_sim.chain import GENESIS_LINK, CustodyChain  # noqa: E402

SEED, ITEM = 20261117, "ITEM-0001"
ROWS = []


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


# ---- chains ---------------------------------------------------------------- #

def base():
    c = CustodyChain(seed=SEED)
    c.recognise_issuer("ISS-1")
    c.issue_credential("CRED-1", "ISS-1", "any", {"actions": "seize,transfer,examine,store"}, 0)
    c.issue_credential("CRED-2", "ISS-1", "any", {"actions": "seize,transfer,examine,store"}, 0)
    c.issue_credential("CRED-N", "ISS-1", "any", {"actions": "seize"}, 0)   # 'transfer' refused, SIGNED
    c.register_item(ITEM, 0, "scene")
    return c


def run(c, plan):
    """plan: list of credential ids; 'UNKNOWN' yields an unsigned refusal."""
    t = 0
    for cid in plan:
        t += 1
        c.handle(ITEM, "CRED-UNKNOWN" if cid == "UNKNOWN" else cid, "transfer", "p%d" % t, t)
    return c


def keys(c):
    return {k: v.public_key for k, v in c.credentials.items()}


def erase(c, keep=()):
    for d in (c._signing, c._holder_keys):
        for k in list(d):
            if k not in keep:
                del d[k]


def relink(ev, start=0):
    prev = ev[start - 1].chain_link if start else GENESIS_LINK
    for e in ev[start:]:
        e.chain_link = hashlib.sha256(prev + e.event_digest + (e.attribution_proof or b"")).digest()
        prev = e.chain_link


def redigest(e):
    e.event_digest = hashlib.sha256(e.canonical()).digest()


def fabricate_refusal(template, event_id):
    """A credential-less refusal, made with no key at all."""
    e = copy.deepcopy(template)
    e.event_id, e.outcome, e.refusal_reason = event_id, "refused", "unknown credential"
    e.holder_binding = e.attribution_proof = None
    e.place = "fabricated"
    redigest(e)
    return e


def read(label, c, expect):
    r = c.verify_record(ITEM, keys(c))
    got = "ESCAPES" if r["ok"] else "detected"
    ROWS.append((label, expect, got))
    print("  %-62s ok=%-5s integrity=%-5s n=%-2d attributed=%-2d no_holder=%d no_key=%d  expect %-8s -> %s%s"
          % (label, r["ok"], r["integrity"], r["event_count"], r["attributed_count"], r["no_holder_count"],
             r["no_key_verifies_count"], expect, got, "" if got == expect else "   *** DIFFERS ***"))
    return r


# ---- cases ----------------------------------------------------------------- #

MIDDLE = ["CRED-1"] * 4 + ["UNKNOWN"] + ["CRED-1"] * 5          # unsigned refusal at index 4
TAIL = ["CRED-1"] * 8 + ["UNKNOWN", "UNKNOWN"]                   # unsigned refusals at 8, 9
SIGNED = ["CRED-1"] * 10


def middle_cases():
    print("UNSIGNED REFUSAL IN THE MIDDLE (index 4; signed events follow)")

    def case(label, alter, start):
        c = run(base(), MIDDLE)
        erase(c)
        alter(c.events[ITEM])
        relink(c.events[ITEM], start)
        read(label, c, "detected")

    case("middle: unsigned refusal deleted", lambda ev: ev.pop(4), 4)
    case("middle: unsigned refusal moved (swapped with 5)",
         lambda ev: ev.__setitem__(slice(4, 6), [ev[5], ev[4]]), 4)
    case("middle: unsigned refusal duplicated", lambda ev: ev.insert(5, copy.deepcopy(ev[4])), 5)
    case("middle: unsigned refusal fabricated and inserted",
         lambda ev: ev.insert(4, fabricate_refusal(ev[4], "evt-999999")), 4)


def tail_cases():
    print("TAIL (no signed event follows) - the residual, expected to escape")

    def case(label, plan, alter, start):
        c = run(base(), plan)
        erase(c)
        alter(c.events[ITEM])
        relink(c.events[ITEM], start)
        read(label, c, "ESCAPES")

    case("tail: last unsigned refusal deleted", TAIL, lambda ev: ev.pop(9), 9)
    case("tail: first of two unsigned refusals deleted", TAIL, lambda ev: ev.pop(8), 8)
    case("tail: two unsigned refusals reordered", TAIL,
         lambda ev: ev.__setitem__(slice(8, 10), [ev[9], ev[8]]), 8)
    case("tail: unsigned refusal duplicated", TAIL, lambda ev: ev.append(copy.deepcopy(ev[9])), 10)
    case("tail: fabricated unsigned refusal appended", SIGNED,
         lambda ev: ev.append(fabricate_refusal(ev[9], "evt-999999")), 10)

    def rewrite_last(ev):
        e = ev[9]
        e.outcome, e.refusal_reason = "refused", "unknown credential"
        e.holder_binding = e.attribution_proof = None
        redigest(e)
    case("tail: last signed event rewritten as unsigned refusal", SIGNED, rewrite_last, 9)
    case("tail: truncation (last signed event deleted)", SIGNED, lambda ev: ev.pop(9), 9)


def signed_refusal_cases():
    print("SIGNED REFUSAL (known credential, claims do not cover) - proof stripped; B'")
    for label, plan, pos in (("signed refusal, middle: proof stripped", ["CRED-1"] * 4 + ["CRED-N"] + ["CRED-1"] * 5, 4),
                             ("signed refusal, tail: proof stripped", ["CRED-1"] * 9 + ["CRED-N"], 9)):
        c = run(base(), plan)
        assert c.events[ITEM][pos].outcome == "refused" and c.events[ITEM][pos].attribution_proof
        erase(c)
        c.events[ITEM][pos].attribution_proof = None
        relink(c.events[ITEM], pos)
        read(label, c, "detected")


def insider_cases():
    print("INSIDER holding CRED-2's key re-signs a CRED-1 event as CRED-2 (proof substitution); C with A")

    def resign(c, idx, cid):
        sk = c._signing[cid]
        ev = c.events[ITEM]
        e = ev[idx]
        prev = ev[idx - 1].chain_link if idx else GENESIS_LINK
        e.attribution_proof = sk.sign(e.event_digest + e.holder_binding + prev)
        relink(ev, idx)

    # Middle: a later event is signed by ANOTHER custodian (CRED-1), whose key the insider lacks.
    c = run(base(), ["CRED-1"] * 5 + ["CRED-2"] * 5)
    erase(c, keep=("CRED-2",))
    resign(c, 2, "CRED-2")
    read("insider: event 2 re-signed; CRED-1 signs events 3-4 after it", c, "detected")

    # Suffix of the insider's own: event 4 (CRED-1's) re-signed, then the insider re-signs 5-9,
    # which are all their own, in order, over the recomputed links.
    c = run(base(), ["CRED-1"] * 5 + ["CRED-2"] * 5)
    erase(c, keep=("CRED-2",))
    for i in range(4, 10):
        resign(c, i, "CRED-2")
    r = read("insider: event 4 re-signed; 5-9 all the insider's own", c, "ESCAPES")
    print("      attribution of event 4 now reads: %s (was CRED-1)" % r["attributed"][4])


def main():
    before = sha(HERE / "chain.py")
    print("chain.py sha256", before)
    for plan in (MIDDLE, TAIL, SIGNED):
        c = run(base(), plan)
        assert c.verify_record(ITEM, keys(c))["ok"], "baseline must verify"
    print("baselines: all three chains verify untouched\n")
    middle_cases()
    tail_cases()
    signed_refusal_cases()
    insider_cases()
    print("\nchain.py unchanged:", before == sha(HERE / "chain.py"))
    differ = [r for r in ROWS if r[1] != r[2]]
    print("RESULT: %d cases, %d as expected, %d differ" % (len(ROWS), len(ROWS) - len(differ), len(differ)))
    for label, exp, got in differ:
        print("  DIFFERS: %s - expected %s, got %s" % (label, exp, got))


if __name__ == "__main__":
    main()
