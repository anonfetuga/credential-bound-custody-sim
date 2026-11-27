"""The four rebuilt-chain cases.  Pre-run brief 05, 2026-11-25.

Reordering, duplication, first-event deletion and proof removal, each against a writer of the store who holds
no secret.  chain.py is imported and never changed.  Reports readings; asserts nothing but the untouched control.

Run: python -I -B analysis/custody_sim/test_rebuilt_chain_cases.py
"""

from __future__ import annotations

import copy
import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from custody_sim.chain import GENESIS_LINK, build_chain  # noqa: E402

SEED, N, MID = 20261117, 10, 5


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def fresh():
    c, item = build_chain(N, SEED)
    c._signing.clear()
    c._holder_keys.clear()
    return c, item


def relink(events, start):
    """Recompute chain_link from `start` on, from stored digests alone. No key."""
    prev = events[start - 1].chain_link if start else GENESIS_LINK
    for e in events[start:]:
        e.chain_link = hashlib.sha256(prev + e.event_digest + (e.attribution_proof or b"")).digest()  # brief 06: link covers proof (C)
        prev = e.chain_link


def redigest(e):
    e.event_digest = hashlib.sha256(e.canonical()).digest()


def read(label, c, item):
    r = c.verify_record(item, {k: v.public_key for k, v in c.credentials.items()})
    ev = c.events[item]
    hops = sum(c.verify_hop(item, i, "CRED-1") for i in range(len(ev)))
    print("  %-52s ok=%-5s integrity=%-5s events=%-2d attributed=%-2d no_holder=%d no_key=%d | integrity_only=%-5s hops=%d/%d"
          % (label, r["ok"], r["integrity"], r["event_count"], r["attributed_count"], r["no_holder_count"],
             r["no_key_verifies_count"], c.verify_record_integrity_only(item), hops, len(ev)))
    return r["ok"]


def swap(ev):
    ev[MID], ev[MID + 1] = ev[MID + 1], ev[MID]


def duplicate(ev):
    ev.insert(MID + 1, copy.deepcopy(ev[MID]))


def drop_first(ev):
    del ev[0]


def structural(name, alter, start):
    c, item = fresh()
    alter(c.events[item])
    control = read(name + ": control, links untouched", c, item)
    c, item = fresh()
    alter(c.events[item])
    relink(c.events[item], start)
    return control, read(name + ": links recomputed", c, item)


def proofs():
    c, item = fresh()
    c.events[item][MID].attribution_proof = None
    i = read("proof removal (i): proof removed only", c, item)

    def altered(redo, strip):
        c, item = fresh()
        e = c.events[item][MID]
        e.place = "TAMPERED"
        # Brief 06: strip BEFORE relinking. Under C the link covers the proof, so a faithful
        # keyless writer removes the proof first and then recomputes. (Was: relink, then strip.)
        if strip:
            e.attribution_proof = None
        if redo:
            redigest(e)
            relink(c.events[item], MID)
        return c, item

    c1 = read("proof removal (ii): control, place changed only", *altered(False, False))
    c2 = read("proof removal (ii): control, recomputed, proof kept", *altered(True, False))
    ii = read("proof removal (ii): recomputed, proof removed", *altered(True, True))
    return i, c1, c2, ii


def main():
    before = sha(HERE / "chain.py")
    print("chain.py sha256", before)
    c, item = fresh()
    assert read("untouched", c, item), "untouched record must verify"
    out = {
        "reordering": structural("reordering", swap, MID),
        "duplication": structural("duplication", duplicate, MID),
        "first-event deletion": structural("first-event deletion", drop_first, 0),
    }
    i, c1, c2, ii = proofs()
    print("chain.py unchanged:", before == sha(HERE / "chain.py"))
    print("RESULT")
    for k, (control, rebuilt) in out.items():
        print("  %-22s control %s; recomputed %s" % (k, "NOT DETECTED" if control else "detected",
                                                      "ESCAPES" if rebuilt else "detected"))
    print("  %-22s %s" % ("proof removal (i)", "ESCAPES" if i else "detected"))
    print("  %-22s controls %s, %s; recomputed and removed %s"
          % ("proof removal (ii)", "NOT DETECTED" if c1 else "detected", "NOT DETECTED" if c2 else "detected",
             "ESCAPES" if ii else "detected"))


if __name__ == "__main__":
    main()
