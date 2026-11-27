"""Position sweep of the keyless-rebuild cases.  Pre-run brief 07, 2026-11-26.

Every alteration at every position of three ten-event chains, each case from a fresh chain with
keys erased (the insider block keeps CRED-2's key only). The writer recomputes what needs no key:
digests and links, SHA-256(prev || digest || proof). chain.py is imported and never changed.

The PREDICTION is computed from the brief's rule alone, before reading the verifier:
  keyless: detected iff links were not recomputed, OR an event is left with a binding but no
           proof, OR a signed event sits AT OR AFTER the first changed position of the altered
           chain; otherwise escapes.  ("At or after": a signed event moved into the changed
           position signs a predecessor it no longer has, e.g. the event following a deletion.)
  insider: detected iff a CRED-1 event, whose key the insider lacks, follows the re-signed position.

Run: python -I -B analysis/custody_sim/sweep_positions.py
"""

from __future__ import annotations

import copy
import csv
import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
sys.path.insert(0, str(HERE.parent))

from custody_sim.chain import GENESIS_LINK, CustodyChain  # noqa: E402

SEED, ITEM, N = 20261117, "ITEM-0001", 10
OUT = ROOT / "outputs" / "tables" / "custody-sim-position-sweep-2026-11-26.csv"

PLANS = {
    "S": ["CRED-1"] * N,
    "M": ["UNKNOWN" if i in (3, 8, 9) else "CRED-1" for i in range(N)],
    "I": ["CRED-1"] * 5 + ["CRED-2"] * 5,
}


def build(plan):
    c = CustodyChain(seed=SEED)
    c.recognise_issuer("ISS-1")
    for cid in ("CRED-1", "CRED-2"):
        c.issue_credential(cid, "ISS-1", "any", {"actions": "seize,transfer,examine,store"}, 0)
    c.register_item(ITEM, 0, "scene")
    for t, cid in enumerate(plan, 1):
        c.handle(ITEM, "CRED-UNKNOWN" if cid == "UNKNOWN" else cid, "transfer", "p%d" % t, t)
    return c


def keys(c):
    return {k: v.public_key for k, v in c.credentials.items()}


def erase(c, keep=()):
    for d in (c._signing, c._holder_keys):
        for k in list(d):
            if k not in keep:
                del d[k]


def relink(ev, start):
    prev = ev[start - 1].chain_link if start else GENESIS_LINK
    for e in ev[start:]:
        e.chain_link = hashlib.sha256(prev + e.event_digest + (e.attribution_proof or b"")).digest()
        prev = e.chain_link


def redigest(e):
    e.event_digest = hashlib.sha256(e.canonical()).digest()


def ident(e):
    return (e.event_id, e.event_digest, e.attribution_proof, e.holder_binding)


def first_changed(orig, new):
    for k in range(min(len(orig), len(new))):
        if ident(orig[k]) != ident(new[k]):
            return k
    return min(len(orig), len(new))


def signed(e):
    return e.attribution_proof is not None


# ---- the seven keyless alterations; each returns (applicable, relinked) ---- #

def a1_delete(ev, i):
    ev.pop(i)
    relink(ev, i) if i < len(ev) else None
    return True, True


def a2_swap(ev, i):
    if i + 1 >= len(ev):
        return False, False
    ev[i], ev[i + 1] = ev[i + 1], ev[i]
    relink(ev, i)
    return True, True


def a3_duplicate(ev, i):
    ev.insert(i + 1, copy.deepcopy(ev[i]))
    relink(ev, i + 1)
    return True, True


def a4_strip_only(ev, i):
    if not signed(ev[i]):
        return False, False
    ev[i].attribution_proof = None
    return True, False


def a5_change_strip(ev, i):
    e = ev[i]
    e.place = "TAMPERED"
    e.attribution_proof = None
    redigest(e)
    relink(ev, i)
    return True, True


def a6_rewrite_unsigned(ev, i):
    e = ev[i]
    if not signed(e):
        return False, False
    e.holder_binding = e.attribution_proof = None
    e.outcome, e.refusal_reason = "refused", "unknown credential"
    redigest(e)
    relink(ev, i)
    return True, True


def a7_fabricate(ev, i):
    e = copy.deepcopy(ev[min(i, len(ev) - 1)])
    e.event_id, e.place = "evt-9%05d" % i, "fabricated"
    e.outcome, e.refusal_reason = "refused", "unknown credential"
    e.holder_binding = e.attribution_proof = None
    redigest(e)
    ev.insert(i, e)
    relink(ev, i)
    return True, True


ALTS = [("1 delete", a1_delete, N), ("2 swap with next", a2_swap, N), ("3 duplicate", a3_duplicate, N),
        ("4 strip proof only", a4_strip_only, N), ("5 change field, strip, relink", a5_change_strip, N),
        ("6 rewrite as unsigned refusal", a6_rewrite_unsigned, N), ("7 insert fabricated refusal", a7_fabricate, N + 1)]


def predict(new, f, relinked):
    if not relinked:
        return "detected"
    if any(e.holder_binding is not None and e.attribution_proof is None for e in new):
        return "detected"
    if any(signed(e) for e in new[f:]):
        return "detected"
    return "ESCAPES"


def read(c):
    r = c.verify_record(ITEM, keys(c))
    return r, ("ESCAPES" if r["ok"] else "detected")


def main():
    before = hashlib.sha256((HERE / "chain.py").read_bytes()).hexdigest()
    print("chain.py sha256", before)
    for name, plan in PLANS.items():
        assert build(plan).verify_record(ITEM, keys(build(plan)))["ok"], "baseline %s must verify" % name
    print("baselines: S, M, I verify untouched")

    rows = []
    for chain in ("S", "M"):
        for label, fn, npos in ALTS:
            for i in range(npos):
                c = build(PLANS[chain])
                orig = copy.deepcopy(c.events[ITEM])
                erase(c)
                ok_app, relinked = fn(c.events[ITEM], i)
                if not ok_app:
                    continue
                new = c.events[ITEM]
                pred = predict(new, first_changed(orig, new), relinked)
                r, got = read(c)
                hops = sum(c.verify_hop(ITEM, j, "CRED-1") for j in range(len(new)))
                rows.append([chain, label, i, pred, got, r["integrity"], r["no_key_verifies_count"],
                             r["no_holder_count"], "%d/%d" % (hops, len(new))])

    for i in range(5):
        c = build(PLANS["I"])
        erase(c, keep=("CRED-2",))
        ev = c.events[ITEM]
        for j in [i] + list(range(5, N)):
            prev = ev[j - 1].chain_link if j else GENESIS_LINK
            ev[j].attribution_proof = c._signing["CRED-2"].sign(ev[j].event_digest + ev[j].holder_binding + prev)
            relink(ev, j)
        pred = "detected" if i < 4 else "ESCAPES"
        r, got = read(c)
        rows.append(["I", "8 insider re-signs as CRED-2", i, pred, got, r["integrity"],
                     r["no_key_verifies_count"], r["no_holder_count"], "n/a"])

    OUT.parent.mkdir(parents=True, exist_ok=True)
    with OUT.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["chain", "alteration", "position", "predicted", "observed", "integrity",
                    "no_key_verifies", "no_holder", "verify_hop_true"])
        w.writerows(rows)

    differ = [r for r in rows if r[3] != r[4]]
    det = [r for r in rows if r[3] == "detected"]
    esc = [r for r in rows if r[3] == "ESCAPES"]
    k, caught = len(det), sum(r[4] == "detected" for r in det)
    print("\ncases %d | predicted detected (k) %d | predicted escape %d" % (len(rows), k, len(esc)))
    print("predicted-detected: caught %d of %d   pass@k = %s   pass^k = %.4f"
          % (caught, k, "1.0" if caught else "0.0", caught / k))
    print("predicted-escape:   escaped %d of %d" % (sum(r[4] == "ESCAPES" for r in esc), len(esc)))
    print("escape cases:")
    for r in esc:
        print("   %s  %-32s pos %-2d -> %s" % (r[0], r[1], r[2], r[4]))
    print("readings that DIFFER from prediction: %d" % len(differ))
    for r in differ:
        print("   DIFFERS %s  %-32s pos %-2d predicted %s observed %s" % (r[0], r[1], r[2], r[3], r[4]))
    print("wrote", OUT.relative_to(ROOT))
    print("chain.py unchanged:", before == hashlib.sha256((HERE / "chain.py").read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
