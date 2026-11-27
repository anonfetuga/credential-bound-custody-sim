"""Tests for the credential-bound custody chain simulation.

Tests from the start, per computational-execution/references/artifact-build.md: a research
artefact whose behaviour nobody can reproduce cannot support a claim.

Run:  python -I -m pytest analysis/custody_sim/test_custody_sim.py -v
  or: python -I analysis/custody_sim/test_custody_sim.py      (no pytest needed)

Most tests name the requirement they cover. CORRECTED 2026-11-25 (J2-094): this line read
"Each test names the requirement it covers", and three do not - the credential-less-refusal
test, the accepted-event test and the no-key-verifies test exercise behaviour without naming a
requirement. Where a docstring named a requirement the test does not actually assert, the
DOCSTRING was corrected rather than the assertion, so no test behaviour changed.
"""

from __future__ import annotations

import dataclasses
import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from custody_sim.chain import CustodyChain, build_chain  # noqa: E402

SEED = 20261117


# --------------------------------------------------------------------------- #
# The design decision: the absent foreign key                                 #
# --------------------------------------------------------------------------- #

def test_handling_event_carries_no_credential_or_holder_reference():
    """FR-12 at the storage layer. THE ABSENCE IS THE DESIGN DECISION.

    A credential_id or holder_id on HandlingEvent would satisfy FR-08 and destroy FR-12:
    any reader could group events by it. This test exists so the field cannot be
    reintroduced quietly by a later change.
    """
    fields = {f.name for f in dataclasses.fields(
        build_chain(1, SEED)[0].events["ITEM-0001"][0])}
    forbidden = {"credential_id", "holder_id", "holder", "issuer_id", "credential",
                 "subject_id", "custodian_id"}
    assert not (fields & forbidden), (
        "HandlingEvent reintroduced a linkable reference: %s" % (fields & forbidden))


def test_fr11_the_verifier_receives_only_decision_relevant_attributes():
    """*** FR-11, AND THIS TEST IS ITS ACCEPTANCE CRITERION EXECUTED (J2-048 repair). ***

    FR-11: "enumerate the attributes a verifier receives; any attribute not required by that
    decision is a failure." So this test enumerates them and fails on any extra.

    Before the repair the verifier received the whole AuthorityCredential - every claim,
    issued_at, and the PUBLIC KEY - when the handling decision needs almost none of it.
    """
    from custody_sim.chain import DECISION_CLAIMS, Presentation

    c = CustodyChain(seed=SEED)
    c.recognise_issuer("ISS-1")
    c.issue_credential("CRED-1", "ISS-1", "any", {
        "actions": "transfer,examine",
        "rank": "Inspector",                 # none of these three is needed to decide
        "badge_number": "B-4417",
        "clearance": "SECRET",
    }, 0)

    p = c.credentials["CRED-1"].present()
    assert isinstance(p, Presentation)

    # The claims disclosed are EXACTLY the decision-relevant ones.
    assert set(p.claims) == DECISION_CLAIMS == {"actions"}
    for withheld in ("rank", "badge_number", "clearance"):
        assert withheld not in p.claims, "FR-11 breached: %r was disclosed" % withheld

    # The whole surface the verifier sees, enumerated. Any new field must be justified here.
    assert set(p.__dataclass_fields__) == {"credential_id", "issuer_id", "scope", "claims"}

    # The public key is needed for ATTRIBUTION RESOLUTION, never for the handling decision.
    assert not hasattr(p, "public_key"), "the public key must not be disclosed to the decision"
    assert not hasattr(p, "issued_at")

    # And the decision still works on the filtered presentation.
    c.register_item("ITEM-1", 0, "scene")
    _, decision = c.handle("ITEM-1", "CRED-1", "transfer", "p", 1)
    assert decision == "accepted"
    _, refused = c.handle("ITEM-1", "CRED-1", "destroy", "p", 2)
    assert refused == "refused", "an action outside the disclosed claims must be refused"


def test_a_credential_less_refusal_carries_no_binding_and_no_sentinel():
    """*** J2-051 REGRESSION TEST. ***

    A refusal against an unknown credential has NO HOLDER to bind to. It previously got a
    32-zero-byte sentinel, which was IDENTICAL on every such event across every item - a
    trivially matchable cross-item value, exactly what FR-12 forbids - and which collided with
    GENESIS_LINK. This test exists so the sentinel cannot return.
    """
    from custody_sim.chain import GENESIS_LINK, NO_HOLDER

    c = CustodyChain(seed=SEED)
    c.recognise_issuer("ISS-1")
    c.issue_credential("CRED-1", "ISS-1", "any", {"actions": "any"}, 0)
    for item in ("ITEM-A", "ITEM-B"):
        c.register_item(item, 0, "scene")
        c.handle(item, "CRED-1", "transfer", "p", 1)
        c.handle(item, "CRED-UNKNOWN", "transfer", "p", 2)   # refusal, no holder

    a = c.events["ITEM-A"][1]
    b = c.events["ITEM-B"][1]
    assert a.holder_binding is None and b.holder_binding is None, "the sentinel is back"
    assert a.attribution_proof is None and b.attribution_proof is None
    assert a.holder_binding != GENESIS_LINK, "the sentinel collided with GENESIS_LINK"

    # The three-way report keeps the red flag separate from "nothing to attribute".
    r = c.verify_record("ITEM-A", _keys(c))
    assert r["integrity"]
    assert r["attributed"] == ["CRED-1", NO_HOLDER]
    assert r["no_holder"] == [1]
    assert r["no_key_verifies"] == [], "a credential-less refusal must NOT read as a red flag"
    assert r["ok"], "a legitimate refusal must not spoil the record"

    # The digest commits to the ABSENCE, so a binding cannot be substituted in afterwards.
    a.holder_binding = b"\xaa" * 32
    assert not c.verify_record("ITEM-A", _keys(c))["integrity"], (
        "substituting a binding into a no-holder event went undetected")


def test_an_accepted_event_with_no_binding_is_a_corrupt_record():
    """J2-051. No binding is legitimate ONLY for a refusal."""
    c, item = build_chain(2, SEED)
    c.events[item][1].holder_binding = None
    c.events[item][1].attribution_proof = None
    assert not c.verify_hop(item, 1, "CRED-1"), (
        "an accepted event with no holder binding must not verify")


def test_bindings_for_the_same_holder_differ_across_items_and_events():
    """FR-12. The binding is a PRF output, so it must not repeat across items or events."""
    c = CustodyChain(seed=SEED)
    c.recognise_issuer("ISS-1")
    c.issue_credential("CRED-1", "ISS-1", "any", {"actions": "any"}, 0)
    c.register_item("ITEM-A", 0, "scene")
    c.register_item("ITEM-B", 0, "scene")
    a, _ = c.handle("ITEM-A", "CRED-1", "transfer", "p", 1)
    b, _ = c.handle("ITEM-B", "CRED-1", "transfer", "p", 2)
    assert a.holder_binding != b.holder_binding
    assert len(a.holder_binding) == 32


# --------------------------------------------------------------------------- #
# Attribution and the chain                                                   #
# --------------------------------------------------------------------------- #

def test_one_holder_per_event_and_proof_verifies():
    """FR-08, FR-17. Exactly one holder, and a party given the key can check it."""
    c, item = build_chain(3, SEED)
    for i in range(3):
        assert c.verify_hop(item, i, "CRED-1")
        assert c.resolve(item, i, c.credentials["CRED-1"].public_key)


def _keys(c):
    return {cid: cred.public_key for cid, cred in c.credentials.items()}


def test_whole_record_verifies_integrity_and_attribution():
    """FR-18, NFR-12 as scoped 2026-11-17 to include per-event attribution.

    CORRECTED 2026-11-25 (J2-092): this docstring also named FR-15, but the test asserts
    integrity, no_key_verifies, ok and attribution and makes NO assertion about chronology,
    which is FR-15's acceptance. The docstring was corrected rather than an assertion added,
    so no test behaviour changed. FR-15 remains unexercised - see §1d of the disclosures.
    """
    c, item = build_chain(10, SEED)
    r = c.verify_record(item, _keys(c))
    assert r["integrity"]
    assert r["no_key_verifies"] == []
    assert r["ok"]
    assert all(w == "CRED-1" for w in r["attributed"])


def test_an_intact_chain_of_unattributable_events_is_reported():
    """*** THE REASON NFR-12 WAS SCOPED TO INCLUDE ATTRIBUTION. ***

    Researcher, 2026-11-17: "an intact chain of unauthorised events is still intact". Integrity
    alone cannot catch this; whole-record attribution can, and reports WHICH events.
    """
    c, item = build_chain(4, SEED)
    # a fifth event signed by a credential the verifier is NOT given
    c.issue_credential("CRED-OUTSIDER", "ISS-1", "any", {"actions": "any"}, 0)
    c.handle(item, "CRED-OUTSIDER", "transfer", "nowhere", occurred_at=99)

    released = {"CRED-1": c.credentials["CRED-1"].public_key}
    r = c.verify_record(item, released)
    assert r["integrity"], "the chain is intact - that is the point"
    assert r["no_key_verifies"] == [4], "the unauthorised event was not reported"
    assert not r["ok"], "ok must be False when an event cannot be attributed"


def test_integrity_only_does_not_satisfy_nfr12():
    """The separate method exists so the weaker claim cannot be mistaken for the stronger."""
    c, item = build_chain(4, SEED)
    c.issue_credential("CRED-OUTSIDER", "ISS-1", "any", {"actions": "any"}, 0)
    c.handle(item, "CRED-OUTSIDER", "transfer", "nowhere", occurred_at=99)
    assert c.verify_record_integrity_only(item), (
        "integrity passes on a chain containing an unattributable event - which is exactly "
        "why integrity alone does not satisfy NFR-12")


def test_alteration_of_a_stored_event_is_detected():
    """FR-18, NFR-04. Detection, not prevention — the chain makes it evident."""
    c, item = build_chain(5, SEED)
    assert c.verify_record(item, _keys(c))["integrity"]
    c.events[item][2].place = "tampered"          # alter a stored event
    assert not c.verify_record(item, _keys(c))["integrity"], "alteration went undetected"


def test_altering_an_early_event_breaks_every_later_link():
    """FR-18. The point of a hash chain: the break propagates forward."""
    c, item = build_chain(6, SEED)
    original = [e.chain_link for e in c.events[item]]
    c.events[item][1].action = "swapped"
    c.events[item][1].event_digest = hashlib.sha256(
        c.events[item][1].canonical()).digest()
    # recompute only event 1's link; later links no longer follow from it
    assert not c.verify_record(item, _keys(c))["integrity"]
    assert original[5] == c.events[item][5].chain_link, (
        "the stored later links are unchanged — it is the recomputation that fails")


# --------------------------------------------------------------------------- #
# Rotation and revocation — the FR-09 / FR-10 split                           #
# --------------------------------------------------------------------------- #

def test_past_attributions_survive_revocation():
    """FR-10. Revocation ends FUTURE authority without erasing PAST accountability."""
    c, item = build_chain(3, SEED)
    c.change_status("CRED-1", "revoked", changed_at=99, reason="withdrawn")
    for i in range(3):
        assert c.verify_hop(item, i, "CRED-1"), (
            "a pre-revocation event lost its attribution — FR-10 broken")
        assert c.resolve(item, i, c.credentials["CRED-1"].public_key)


def test_past_attributions_survive_rotation():
    """FR-09."""
    c, item = build_chain(3, SEED)
    c.change_status("CRED-1", "superseded", changed_at=99, reason="rotated")
    for i in range(3):
        assert c.verify_hop(item, i, "CRED-1")


def test_handling_after_revocation_is_refused_and_recorded():
    """FR-13, FR-14. Refused, and the refusal is on the record."""
    c, item = build_chain(2, SEED)
    c.change_status("CRED-1", "revoked", changed_at=5, reason="withdrawn")
    ev, decision = c.handle(item, "CRED-1", "transfer", "lab-x", occurred_at=6)
    assert decision == "refused"
    assert ev.outcome == "refused"
    assert ev.refusal_reason == "credential revoked"
    assert c.events[item][-1].event_id == ev.event_id, "the refusal was not recorded"


def test_claims_outside_scope_are_refused():
    """NFR-02. The decision comes from the presented claims."""
    c = CustodyChain(seed=SEED)
    c.recognise_issuer("ISS-1")
    c.issue_credential("CRED-R", "ISS-1", "any", {"actions": "examine"}, 0)
    c.register_item("ITEM-C", 0, "scene")
    _, decision = c.handle("ITEM-C", "CRED-R", "transfer", "p", 1)
    assert decision == "refused"


def test_unrecognised_issuer_is_refused():
    """FR-07."""
    c = CustodyChain(seed=SEED)
    c.recognise_issuer("ISS-1")
    c.issue_credential("CRED-1", "ISS-1", "any", {"actions": "any"}, 0)
    c.register_item("ITEM-D", 0, "scene")
    del c.anchors["ISS-1"]                       # issuer no longer recognised
    _, decision = c.handle("ITEM-D", "CRED-1", "transfer", "p", 1)
    assert decision == "refused"


# --------------------------------------------------------------------------- #
# Determinism                                                                 #
# --------------------------------------------------------------------------- #

def test_same_seed_reproduces_the_chain_exactly():
    """artifact-build.md: an artefact that behaves differently each run cannot be evaluated."""
    a, item = build_chain(8, SEED)
    b, _ = build_chain(8, SEED)
    assert [e.chain_link for e in a.events[item]] == [e.chain_link for e in b.events[item]]
    assert [e.attribution_proof for e in a.events[item]] == \
           [e.attribution_proof for e in b.events[item]]


# --------------------------------------------------------------------------- #
# *** THE RESIDUAL, DEMONSTRATED RATHER THAN ARGUED ***                       #
# --------------------------------------------------------------------------- #

def test_residual_is_real_cross_item_linkability_after_resolution():
    """*** FR-12's DISCLOSED RESIDUAL. THIS TEST PASSING IS THE FINDING, NOT A FAILURE. ***

    A verifier granted resolution for ONE event obtains the credential's public key. This
    shows it can thereafter verify that custodian's events on OTHER evidence items — the
    capability is per custodian and permanent, and cannot be un-learned.

    Disclosed in notes/DISCLOSURES-AND-FUTURE-WORK-2026-11-17.md §0 and §1, and this test is
    the empirical half of what Stage 5 otherwise argues formally.
    """
    c = CustodyChain(seed=SEED)
    c.recognise_issuer("ISS-1")
    c.issue_credential("CRED-1", "ISS-1", "any", {"actions": "any"}, 0)
    for item in ("ITEM-X", "ITEM-Y", "ITEM-Z"):
        c.register_item(item, 0, "scene")
        c.handle(item, "CRED-1", "transfer", "p", 1)

    # resolution granted for ONE event on ITEM-X only
    released_key = c.credentials["CRED-1"].public_key
    assert c.resolve("ITEM-X", 0, released_key)

    # the same key now resolves that custodian's events on items never granted
    assert c.resolve("ITEM-Y", 0, released_key), "expected the residual to be present"
    assert c.resolve("ITEM-Z", 0, released_key), "expected the residual to be present"


def test_a_verifier_without_the_key_cannot_link():
    """FR-12 AS SCOPED. A verifier NOT granted resolution cannot link — this must hold."""
    c = CustodyChain(seed=SEED)
    c.recognise_issuer("ISS-1")
    c.issue_credential("CRED-1", "ISS-1", "any", {"actions": "any"}, 0)
    c.issue_credential("CRED-2", "ISS-1", "any", {"actions": "any"}, 0)
    c.register_item("ITEM-P", 0, "scene")
    c.register_item("ITEM-Q", 0, "scene")
    c.handle("ITEM-P", "CRED-1", "transfer", "p", 1)
    c.handle("ITEM-Q", "CRED-1", "transfer", "p", 2)

    wrong_key = c.credentials["CRED-2"].public_key
    assert not c.resolve("ITEM-P", 0, wrong_key)
    assert not c.resolve("ITEM-Q", 0, wrong_key)
    assert c.events["ITEM-P"][0].holder_binding != c.events["ITEM-Q"][0].holder_binding


# --------------------------------------------------------------------------- #

# --------------------------------------------------------------------------- #
# Brief 06 (2026-11-26): the keyless rebuild of runs 22 and 23 is now caught   #
# --------------------------------------------------------------------------- #
# Each test erases every private key and holder secret, alters the store, and recomputes
# everything that needs no key - digests and links, with the CURRENT link formula
# SHA-256(prev || digest || proof) - exactly as a writer holding no secret could.

def _keyless(n=10):
    c, item = build_chain(n, SEED)
    c._signing.clear()
    c._holder_keys.clear()
    return c, item


def _relink(events, start=0):
    from custody_sim.chain import GENESIS_LINK
    prev = events[start - 1].chain_link if start else GENESIS_LINK
    for e in events[start:]:
        e.chain_link = hashlib.sha256(prev + e.event_digest + (e.attribution_proof or b"")).digest()
        prev = e.chain_link


def _flagged(c, item):
    r = c.verify_record(item, _keys(c))
    return (not r["ok"]) and r["no_key_verifies_count"] >= 1


def test_keyless_interior_deletion_is_detected():
    """Run 22's case. FR-18: deleting a middle event and recomputing links is caught (A)."""
    c, item = _keyless()
    del c.events[item][5]
    _relink(c.events[item], 5)
    assert c.verify_record_integrity_only(item), "rebuild should be internally consistent"
    assert _flagged(c, item), "interior deletion escaped a keyless rebuild"


def test_keyless_reordering_is_detected():
    """Run 23's case. FR-18: swapping two events and recomputing links is caught (A)."""
    c, item = _keyless()
    ev = c.events[item]
    ev[5], ev[6] = ev[6], ev[5]
    _relink(ev, 5)
    assert _flagged(c, item), "reordering escaped a keyless rebuild"


def test_keyless_duplication_is_detected():
    """Run 23's case. FR-18: inserting a copy of an event and recomputing links is caught (A)."""
    import copy
    c, item = _keyless()
    ev = c.events[item]
    ev.insert(6, copy.deepcopy(ev[5]))
    _relink(ev, 6)
    assert _flagged(c, item), "duplication escaped a keyless rebuild"


def test_keyless_first_event_deletion_is_detected():
    """Run 23's case. FR-16 start gap: dropping event 0 and relinking from genesis is caught (A)."""
    c, item = _keyless()
    del c.events[item][0]
    _relink(c.events[item], 0)
    assert _flagged(c, item), "first-event deletion escaped a keyless rebuild"


def test_stripped_proof_on_an_accepted_event_is_a_red_flag_at_any_position():
    """Run 23's proof removal; J2-065 closed by B'. Middle AND tail, links recomputed."""
    for pos in (5, 9):
        c, item = _keyless()
        c.events[item][pos].attribution_proof = None
        _relink(c.events[item], pos)
        assert _flagged(c, item), "stripped proof on accepted event %d read as legitimate" % pos
        assert not c.verify_hop(item, pos, "CRED-1")


def test_stripped_proof_on_a_signed_refusal_is_a_red_flag():
    """Review Q2 / B'. A refusal against a KNOWN (revoked) credential is signed; stripping its
    proof previously read as NO_HOLDER with ok True, and verify_hop returned True. Tail position,
    where no later signature can help."""
    c, item = build_chain(3, SEED)
    c.change_status("CRED-1", "revoked", changed_at=10, reason="test")
    ev, decision = c.handle(item, "CRED-1", "transfer", "lab-x", occurred_at=11)
    assert decision == "refused" and ev.attribution_proof is not None, "refusal should be signed"
    keys = _keys(c)
    assert c.verify_record(item, keys)["ok"], "baseline must verify"
    c._signing.clear()
    c._holder_keys.clear()
    ev.attribution_proof = None
    _relink(c.events[item], len(c.events[item]) - 1)
    r = c.verify_record(item, keys)
    assert not r["ok"] and r["no_key_verifies"] == [3], r
    assert not c.verify_hop(item, 3, "CRED-1")


def test_another_items_record_is_rejected():
    """Brief 09 (formal argument §1a, run 37), extended by brief 09a. Another item's genuine record -
    whole, a prefix, or a prefix with fabricated unsigned refusals LABELLED X - must not verify as
    this item's in verify_record; integrity_only, verify_hop and resolve() must reject every
    FOREIGN event. The fabricated X refusals are the tail residual and are not asserted on. A
    relabel-only case (item_id field alone set to X) must fail verify_hop, resolve() and
    verify_record (J2-410, J2-414, J2-415)."""
    import copy
    from custody_sim.chain import GENESIS_LINK

    def store():
        c = CustodyChain(seed=SEED)
        c.recognise_issuer("ISS-1")
        c.issue_credential("CRED-1", "ISS-1", "any", {"actions": "transfer"}, 0)
        for item in ("ITEM-X", "ITEM-Y"):
            c.register_item(item, 0, "scene")
        for t in range(6):
            for item in ("ITEM-X", "ITEM-Y"):
                c.handle(item, "CRED-1", "transfer", "p%d" % t, t + 1)
        c._signing.clear()
        c._holder_keys.clear()
        return c

    def fabricated(template, n):
        e = copy.deepcopy(template)
        e.event_id, e.outcome, e.refusal_reason = "evt-9%05d" % n, "refused", "unknown credential"
        e.item_id = "ITEM-X"
        e.holder_binding = e.attribution_proof = None
        e.event_digest = hashlib.sha256(e.canonical()).digest()
        return e

    for label, make in (
            ("whole record", lambda c: copy.deepcopy(c.events["ITEM-Y"])),
            ("prefix", lambda c: copy.deepcopy(c.events["ITEM-Y"][:3])),
            ("prefix plus refusals", lambda c: copy.deepcopy(c.events["ITEM-Y"][:3])
             + [fabricated(c.events["ITEM-Y"][2], 1), fabricated(c.events["ITEM-Y"][2], 2)])):
        c = store()
        ev = make(c)
        prev = GENESIS_LINK
        for e in ev:
            e.chain_link = hashlib.sha256(prev + e.event_digest + (e.attribution_proof or b"")).digest()
            prev = e.chain_link
        c.events["ITEM-X"] = ev
        r = c.verify_record("ITEM-X", _keys(c))
        assert not r["ok"] and not r["integrity"], "another item's record verified (%s)" % label
        assert not c.verify_record_integrity_only("ITEM-X"), label
        pk = c.credentials["CRED-1"].public_key
        foreign = [i for i, e in enumerate(ev) if e.item_id != "ITEM-X"]
        assert foreign, label
        assert not any(c.verify_hop("ITEM-X", i, "CRED-1") for i in foreign), label
        assert not any(c.resolve("ITEM-X", i, pk) for i in foreign), label

    # Relabel-only (J2-410): one of Y's events, item_id field alone set to X, nothing recomputed.
    c = store()
    e = copy.deepcopy(c.events["ITEM-Y"][3])
    e.item_id = "ITEM-X"
    c.events["ITEM-X"][3] = e
    pk = c.credentials["CRED-1"].public_key
    assert not c.resolve("ITEM-X", 3, pk), "resolve accepted a relabelled foreign event"
    assert not c.verify_hop("ITEM-X", 3, "CRED-1")
    assert not c.verify_record("ITEM-X", _keys(c))["ok"]


def _main() -> int:
    fns = [(n, f) for n, f in sorted(globals().items())
           if n.startswith("test_") and callable(f)]
    failed = 0
    for name, fn in fns:
        try:
            fn()
            print("PASS  %s" % name)
        except AssertionError as exc:
            failed += 1
            print("FAIL  %s\n      %s" % (name, exc))
        except Exception as exc:                      # noqa: BLE001
            failed += 1
            print("ERROR %s\n      %r" % (name, exc))
    print("\n%d test(s), %d passed, %d failed" % (len(fns), len(fns) - failed, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(_main())
