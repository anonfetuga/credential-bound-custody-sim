"""Does a rebuilt chain escape detection?  Pre-run brief 04, 2026-11-25.

Deletes a middle event, recomputes the links after it, runs verify_record().  chain.py is imported and
never changed.  This file reports what happens; it asserts only the two controls the brief fixed.

Run: python -I -B analysis/custody_sim/test_rebuilt_chain.py
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from custody_sim.chain import GENESIS_LINK, build_chain  # noqa: E402

SEED, N, MIDDLE = 20261117, 10, 5


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def keys(c):
    return {cid: cred.public_key for cid, cred in c.credentials.items()}


def read(label, c, item):
    r = c.verify_record(item, keys(c))
    print("  %-38s ok=%-5s integrity=%-5s events=%d attributed=%d no_holder=%d no_key_verifies=%d"
          % (label, r["ok"], r["integrity"], r["event_count"], r["attributed_count"],
             r["no_holder_count"], r["no_key_verifies_count"]))
    return r


def relink(events, start):
    """Recompute chain_link from `start` on, from stored digests alone. No key, no chain.py method."""
    prev = events[start - 1].chain_link if start else GENESIS_LINK
    for e in events[start:]:
        e.chain_link = hashlib.sha256(prev + e.event_digest + (e.attribution_proof or b"")).digest()  # brief 06: link covers proof (C)
        prev = e.chain_link


def main():
    before = sha(HERE / "chain.py")
    print("chain.py sha256", before)

    c, item = build_chain(N, SEED)
    a = read("(a) untouched", c, item)
    assert a["ok"], "control (a) must verify"

    c, item = build_chain(N, SEED)
    del c.events[item][MIDDLE]
    b = read("(b) middle deleted, links untouched", c, item)
    assert not b["ok"], "control (b) was recorded as detected by run 6"

    c, item = build_chain(N, SEED)
    c._signing.clear()
    c._holder_keys.clear()
    gone = c.events[item][MIDDLE].event_id
    del c.events[item][MIDDLE]
    relink(c.events[item], MIDDLE)
    r = read("(c) middle deleted, links recomputed", c, item)
    integ = c.verify_record_integrity_only(item)
    hops = [c.verify_hop(item, i, "CRED-1") for i in range(len(c.events[item]))]
    print("  (d) integrity_only=%s  verify_hop true for %d of %d" % (integ, sum(hops), len(hops)))
    print("  deleted %s; remaining %s" % (gone, [e.event_id for e in c.events[item]]))

    after = sha(HERE / "chain.py")
    print("chain.py unchanged:", before == after)
    confirmed = r["ok"] and r["attributed_count"] == N - 1
    print("RESULT:", "CONFIRMED - the rebuilt record passes verify_record" if confirmed
          else "REFUTED - verify_record noticed" if not r["ok"] else "MIXED - see readings")


if __name__ == "__main__":
    main()
