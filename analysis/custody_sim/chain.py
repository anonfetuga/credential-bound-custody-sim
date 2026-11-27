"""Credential-bound custody chain — simulation of the MODEL-08 architecture.

Implements the construction in notes/MODEL-08-ARCHITECTURE-2026-11-17.md as amended 2026-11-26
(briefs 06, 09 and 09a); where this file and MODEL-08 disagree, the disagreement is a finding:

    event_digest       SHA-256 over a canonical serialisation of the event's fields
    chain_link         SHA-256( previous chain_link || event_digest || attribution_proof )
    holder_binding     HMAC-SHA256( k_H, item_id || event_id )
    attribution_proof  Ed25519 signature over ( event_digest || holder_binding || previous chain_link )

*** CHANGED 2026-11-26, pre-run brief 06 (runs 22 and 23, J2-298 / J2-299). *** Previously
chain_link = SHA-256(prev || digest) and the proof signed (digest || binding). Both are unkeyed
or uncovered, so a writer holding no key could delete, reorder, duplicate or drop the first event
and recompute every link. Now:
    A   the proof signs the PREDECESSOR link. Links are cumulative, so the signature commits to
        the whole prefix; any change before a signed event breaks that event's proof.
    C   the link covers the proof (a missing proof contributes ZERO bytes - no sentinel, J2-051),
        so substituting a proof changes every later link and, with A, breaks the next signature.
    B'  verification reads `outcome`: "no holder" only for no binding AND no proof AND refused.
What still escapes is stated in notes/CHAIN-FIX-REVIEW-2026-11-26.md: any change confined to the
suffix after the last signed event (tail truncation included), and an insider re-signing a suffix
whose signed events are all their own.

*** CHANGED 2026-11-26, pre-run brief 09 (formal argument §1a, run 37). *** Every verifier now
rejects an event whose own item_id is not the item being verified. Without it, another item's
genuine record - or its start - passed whole-record verification with no key used, because the
digest commits to item_id but nothing read it back. Brief 09a (J2-410): resolve() now recomputes
the digest, so relabelling only the item_id field fails it. verify_record_integrity_only() checks
no proof, so a writer who relabels AND recomputes digests and links still passes IT (J2-411); it
was never the NFR-12 check. Claim D's remaining assumption - one honest record per item id, in
one store - is DISCLOSED, not enforced (J2-412, J2-413; researcher ruling 2026-11-26).

*** THE ABSENT FOREIGN KEY IS THE DESIGN DECISION. ***
HandlingEvent carries NO credential_id and NO holder identifier. A foreign key from an event to
the credential that authorised it would satisfy FR-08 and destroy FR-12, because any reader could
group events by that key. No cryptography above the store repairs a join that is simply there.
test_custody_sim.py asserts the field stays absent.

Deterministic: all keys derive from a single seed, so a run reproduces exactly.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.exceptions import InvalidSignature

GENESIS_LINK = b"\x00" * 32

#: Marks an event that has NO holder to attribute - a refusal against an unknown credential.
#: Kept distinct from None, the red flag: an event whose proof no released key verifies, or - since
#: B' (brief 06) - any event lacking a binding or a proof that is not a no-binding, no-proof refusal.
#: Conflating the two was what the J2-051 repair had to avoid; see verify_record().
NO_HOLDER = "no-holder"


# --------------------------------------------------------------------------- #
# Deterministic key material                                                  #
# --------------------------------------------------------------------------- #

def _derive(seed: int, label: str, length: int = 32) -> bytes:
    """Deterministic key bytes. SHA-256 based, so a seed reproduces a run exactly."""
    return hashlib.sha256(b"%d|%s" % (seed, label.encode())).digest()[:length]


# --------------------------------------------------------------------------- #
# Entities — mirroring the Step 7 schema, in process                          #
# --------------------------------------------------------------------------- #

#: The claims the handling decision actually needs. Everything else is withheld by FR-11.
DECISION_CLAIMS = frozenset({"actions"})


@dataclass(frozen=True)
class Presentation:
    """*** FR-11's BOUND DISCLOSURE: what the verifier ACTUALLY RECEIVES. *** (J2-048 repair)

    The verifier previously got the whole `AuthorityCredential` - every claim, `issued_at`, and
    the public key - when the handling decision needs almost none of it. This is the projection
    Figure 6.2 already specified as `AuthorityCredential.present(Scope)` and which the code did
    not implement.

    Disclosed, because the decision needs each one. NOTE (J2-080, qualified 2026-11-25):
    "genuinely needs each one" overstated it. credential_id and issuer_id are read at P2
    and P1 - BEFORE the P4 filter bounds anything - so the filter does not reduce their
    exposure; it bounds the CLAIMS only. See J2-081, disclosed in
    notes/DISCLOSURES-AND-FUTURE-WORK-2026-11-17.md §1d. Fields unchanged:
        credential_id  - to look up status (P2). An opaque credential id, not a holder identity.
        issuer_id      - to check the trust anchor (P1).
        scope          - to check the item is in scope (P3).
        claims         - ONLY the keys in DECISION_CLAIMS.

    WITHHELD: every other claim, `issued_at`, and the PUBLIC KEY - which is needed only for
    attribution resolution, never for the handling decision.
    """
    credential_id: str
    issuer_id: str
    scope: str
    claims: Dict[str, str]


@dataclass(frozen=True)
class IssuerTrustAnchor:
    issuer_id: str
    verification_key: Ed25519PublicKey


@dataclass
class AuthorityCredential:
    credential_id: str
    issuer_id: str
    scope: str
    issued_at: int
    claims: Dict[str, str]
    public_key: Ed25519PublicKey

    def present(self, required: frozenset = DECISION_CLAIMS) -> Presentation:
        """FR-11: project this credential down to the attributes the decision needs."""
        return Presentation(
            credential_id=self.credential_id,
            issuer_id=self.issuer_id,
            scope=self.scope,
            claims={k: v for k, v in self.claims.items() if k in required},
        )


@dataclass(frozen=True)
class CredentialStatusChange:
    change_id: str
    credential_id: str
    new_state: str      # 'superseded' | 'revoked'
    changed_at: int
    reason: str


@dataclass
class EvidenceItem:
    item_id: str
    intake_at: int
    intake_place: str


@dataclass
class HandlingEvent:
    """One recorded act of handling.

    NOTE WHAT IS NOT HERE: no credential_id, no holder_id, no issuer_id.
    That absence is FR-12 enforced at the storage layer.
    """
    event_id: str
    item_id: str
    occurred_at: int
    # NOTE (J2-079, documented 2026-11-25): handle() ALWAYS sets recorded_at=occurred_at,
    # so this field can never record a recording delay, yet canonical() includes it and the
    # digest commits to it. Neither MODEL-08 nor the requirement set asks for the pair. Kept
    # because removing it would change every digest and make RUNS.md runs 5-12 stale.
    recorded_at: int
    place: str
    action: str
    outcome: str                      # 'accepted' | 'refused'
    refusal_reason: Optional[str]
    holder_binding: Optional[bytes]   # None where there is NO holder to bind - see below
    attribution_proof: Optional[bytes]
    event_digest: bytes
    chain_link: bytes

    # *** J2-051 REPAIR (2026-11-17). *** These two were previously a 32-zero-byte SENTINEL and an
    # empty proof whenever the credential was unknown. That made EVERY such event, on EVERY item,
    # carry the IDENTICAL binding - a trivially matchable cross-item value, which is exactly the
    # property FR-12 forbids - and it collided with GENESIS_LINK. They are now None, because a
    # refusal against an unknown credential has NO HOLDER to bind to. canonical() serialises None
    # as JSON null, which is distinct from any hex string, so the digest still commits to the
    # ABSENCE and a binding cannot be substituted in later.

    def canonical(self) -> bytes:
        """The fields the digest commits to.

        NOTE (J2-060, corrected 2026-11-25): this docstring read "Derived fields are
        excluded", which the payload contradicts - holder_binding IS derived and IS
        included, deliberately, so the digest commits to the binding and to its absence.
        The behaviour is right; the docstring was wrong. Only the docstring changed.
        """
        payload = {
            "event_id": self.event_id,
            "item_id": self.item_id,
            "occurred_at": self.occurred_at,
            "recorded_at": self.recorded_at,
            "place": self.place,
            "action": self.action,
            "outcome": self.outcome,
            "refusal_reason": self.refusal_reason,
            # None serialises as JSON null - distinct from every hex string, so the digest
            # commits to the absence of a binding as firmly as it would to a binding.
            "holder_binding": (self.holder_binding.hex()
                               if self.holder_binding is not None else None),
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


# --------------------------------------------------------------------------- #
# The chain                                                                   #
# --------------------------------------------------------------------------- #

class CustodyChain:
    """Append-only, hash-chained custody log with credential-bound authorisation."""

    def __init__(self, seed: int = 20261117) -> None:
        self.seed = seed
        self.items: Dict[str, EvidenceItem] = {}
        self.events: Dict[str, List[HandlingEvent]] = {}          # item_id -> events
        self.anchors: Dict[str, IssuerTrustAnchor] = {}
        self.credentials: Dict[str, AuthorityCredential] = {}
        self.status: Dict[str, List[CredentialStatusChange]] = {}  # credential_id -> changes
        # NOTE (J2-072, corrected 2026-11-25): these comments previously read "held by the
        # holder" and "holder's private key". In a single-process simulation THE SIMULATOR
        # HOLDS BOTH - both are derived from this chain's own seed and stored here - so the
        # demonstration cannot show FR-08's "only the holder can produce it" (J2-057,
        # disclosed in notes/DISCLOSURES-AND-FUTURE-WORK-2026-11-17.md §1d). The names are
        # kept because they say what the FIELD MODELS; the comments no longer claim custody.
        self._holder_keys: Dict[str, bytes] = {}                   # models k_H; held HERE, not by a holder
        self._signing: Dict[str, Ed25519PrivateKey] = {}           # models the holder's key; held HERE
        self._n = 0

    # ---- trust state (layer 5) -------------------------------------------- #

    def recognise_issuer(self, issuer_id: str) -> IssuerTrustAnchor:
        sk = Ed25519PrivateKey.from_private_bytes(_derive(self.seed, "issuer:" + issuer_id))
        anchor = IssuerTrustAnchor(issuer_id, sk.public_key())
        self.anchors[issuer_id] = anchor
        return anchor

    def issue_credential(self, credential_id: str, issuer_id: str, scope: str,
                         claims: Dict[str, str], issued_at: int) -> AuthorityCredential:
        if issuer_id not in self.anchors:
            raise ValueError("issuer %r is not recognised" % issuer_id)
        sk = Ed25519PrivateKey.from_private_bytes(
            _derive(self.seed, "holder:" + credential_id))
        self._signing[credential_id] = sk
        self._holder_keys[credential_id] = _derive(self.seed, "kH:" + credential_id)
        cred = AuthorityCredential(credential_id, issuer_id, scope, issued_at,
                                   dict(claims), sk.public_key())
        self.credentials[credential_id] = cred
        self.status.setdefault(credential_id, [])
        return cred

    def change_status(self, credential_id: str, new_state: str, changed_at: int,
                      reason: str) -> CredentialStatusChange:
        if new_state not in ("superseded", "revoked"):
            raise ValueError("new_state must be 'superseded' or 'revoked'")
        self._n += 1
        ch = CredentialStatusChange("chg-%06d" % self._n, credential_id, new_state,
                                    changed_at, reason)
        self.status.setdefault(credential_id, []).append(ch)
        return ch

    def state_as_at(self, credential_id: str, when: int) -> str:
        """'active' is the absence of any change at or before `when` — Step 7's CHECK.

        Cost depends on that credential's own short history, never on the item's chain
        length. This is what keeps per-hop verification independent of N (NFR-06).
        """
        state = "active"
        latest = None
        for ch in self.status.get(credential_id, ()):
            if ch.changed_at <= when and (latest is None or ch.changed_at > latest):
                latest, state = ch.changed_at, ch.new_state
        return state

    # ---- evidence intake (process 3) -------------------------------------- #

    def register_item(self, item_id: str, intake_at: int, intake_place: str) -> EvidenceItem:
        item = EvidenceItem(item_id, intake_at, intake_place)
        self.items[item_id] = item
        self.events[item_id] = []
        return item

    # ---- cryptographic services (layer 4) --------------------------------- #

    def _binding(self, credential_id: str, item_id: str, event_id: str) -> bytes:
        k_h = self._holder_keys[credential_id]
        return hmac.new(k_h, (item_id + "|" + event_id).encode("utf-8"),
                        hashlib.sha256).digest()

    @staticmethod
    def _link(prev_link: bytes, digest: bytes, proof: Optional[bytes]) -> bytes:
        """Option C (brief 06): the link covers the proof. A missing proof adds zero bytes.

        Unambiguous because every field is fixed-length (32, 32, 64): an unsigned event hashes
        64 bytes and a signed one 128. NOTE (J2-373): the lengths are not checked here, and None
        and b"" both add zero bytes; the verifiers separate them by testing `is None`, so an empty
        proof is still flagged.
        """
        return hashlib.sha256(prev_link + digest + (proof or b"")).digest()

    @staticmethod
    def _signed_message(digest: bytes, binding: bytes, prev_link: bytes) -> bytes:
        """Change A (brief 06): what attribution_proof signs - including the PREDECESSOR link."""
        return digest + binding + prev_link

    # ---- policy + record (layers 2 and 3) --------------------------------- #

    def handle(self, item_id: str, credential_id: str, action: str, place: str,
               occurred_at: int) -> Tuple[HandlingEvent, str]:
        """Verify authority at the point of transfer, then record the outcome.

        Returns (event, decision). A refusal is recorded too — FR-14.
        """
        cred = self.credentials.get(credential_id)
        refusal = None
        if cred is None:
            refusal = "unknown credential"
        elif cred.issuer_id not in self.anchors:
            refusal = "issuer not recognised"           # P1
        else:
            st = self.state_as_at(credential_id, occurred_at)
            if st != "active":                          # P2
                refusal = "credential %s" % st
            else:
                # *** P4 BEFORE P3 — FR-11's bound-disclosure filter (J2-048 repair). ***
                # NOTE (J2-069, corrected 2026-11-25): this comment said Figure 8.1's ordering
                # "is recorded as a finding rather than silently reordered here". MODEL-08 now
                # records the correction itself, dated 2026-11-18, so the figure and this code
                # agree and the comment no longer implies an unrecorded divergence.
                # The filter must run BEFORE the claims evaluation, because filtering after the
                # attributes have already been consumed reduces no exposure at all. Figure 8.1
                # carries this same order - P1 -> P2 -> P4 -> P3 -> P5 - since the researcher
                # ruling of 2026-11-18 (finding J2-064) corrected the figure's edge order to
                # match this code. From this point the decision sees ONLY the Presentation -
                # never the credential.
                presentation = cred.present()
                if not self._claims_cover(presentation, action, item_id):   # P3
                    refusal = "claims do not cover the requested action"

        outcome = "refused" if refusal else "accepted"
        self._n += 1
        event_id = "evt-%06d" % self._n

        binding_cred = credential_id if credential_id in self._holder_keys else None
        # J2-051: no credential means NO HOLDER, so None rather than a shared sentinel.
        binding = (self._binding(binding_cred, item_id, event_id)
                   if binding_cred else None)

        ev = HandlingEvent(
            event_id=event_id, item_id=item_id, occurred_at=occurred_at,
            recorded_at=occurred_at, place=place, action=action, outcome=outcome,
            refusal_reason=refusal, holder_binding=binding,
            attribution_proof=None, event_digest=b"", chain_link=b"",
        )
        ev.event_digest = hashlib.sha256(ev.canonical()).digest()
        # Brief 06: read the predecessor link BEFORE signing (A); link AFTER signing (C).
        # Order: digest -> prev -> sign -> link. Acyclic: the proof signs the PREVIOUS link only.
        chain = self.events.setdefault(item_id, [])
        prev = chain[-1].chain_link if chain else GENESIS_LINK
        if binding_cred:
            ev.attribution_proof = self._signing[binding_cred].sign(
                self._signed_message(ev.event_digest, ev.holder_binding, prev))
        ev.chain_link = self._link(prev, ev.event_digest, ev.attribution_proof)
        chain.append(ev)
        return ev, outcome

    @staticmethod
    def _claims_cover(presentation: Presentation, action: str, item_id: str) -> bool:
        """P3. Takes a PRESENTATION, never a credential - FR-11.

        Signature changed by the J2-048 repair: it previously took the whole
        `AuthorityCredential`, which is what made FR-11 unimplementable without noticing.
        """
        allowed = presentation.claims.get("actions", "")
        scope_ok = presentation.scope in ("any", item_id)
        # NOTE (J2-082, documented 2026-11-25): TWO UNDOCUMENTED WILDCARD LITERALS live here
        # and are now named. scope == "any" satisfies the scope test for EVERY item, and
        # claims["actions"] == "any" authorises EVERY action. Both are simulation conveniences,
        # not specified behaviour, and no requirement sanctions either. Behaviour unchanged.
        return scope_ok and (action in allowed.split(",") or allowed == "any")

    # ---- verification ----------------------------------------------------- #

    def verify_hop(self, item_id: str, index: int, credential_id: str) -> bool:
        """NFR-06: verify ONE transfer. Must not touch the rest of the chain.

        Reads: the event, its immediate predecessor's link, the credential, the issuer's
        trust anchor, and that credential's own status history. Nothing proportional to chain
        length. [Corrected 2026-11-26, J2-418: 'exactly' omitted the anchors.]
        """
        chain = self.events[item_id]
        ev = chain[index]
        cred = self.credentials[credential_id]

        # Brief 09: an event that names another item does not belong to this record.
        if ev.item_id != item_id:
            return False

        if cred.issuer_id not in self.anchors:
            return False
        if self.state_as_at(credential_id, ev.occurred_at) != "active" \
                and ev.outcome == "accepted":
            return False
        if hashlib.sha256(ev.canonical()).digest() != ev.event_digest:
            return False
        prev = chain[index - 1].chain_link if index > 0 else GENESIS_LINK
        if self._link(prev, ev.event_digest, ev.attribution_proof) != ev.chain_link:
            return False

        # J2-051: an event with no binding has NO HOLDER to attribute. That is legitimate only
        # for a refusal; an ACCEPTED event with no binding is a corrupt record.
        # B' (brief 06): legitimate ONLY when binding AND proof are BOTH absent and the outcome
        # is refused. A refusal against a KNOWN credential is signed; a binding with its proof
        # stripped was previously returned True here because outcome == "refused".
        if ev.holder_binding is None and ev.attribution_proof is None:
            return ev.outcome == "refused"
        if ev.holder_binding is None or ev.attribution_proof is None:
            return False

        try:
            cred.public_key.verify(ev.attribution_proof,
                                   self._signed_message(ev.event_digest, ev.holder_binding, prev))
        except InvalidSignature:
            return False
        return True

    def verify_record_integrity_only(self, item_id: str) -> bool:
        """Integrity over the whole chain: digests and links, NO key material.

        *** THIS DOES NOT SATISFY NFR-12. *** Kept as a separate, explicitly named method because
        it is a genuinely different claim: it establishes only that the links are self-consistent.
        It checks no signature, so a writer who recomputes digests and links - after deleting,
        reordering, relabelling or substituting events - passes it (runs 22/23; J2-374, J2-411).
        It does NOT establish that the chain was not altered, nor that each event was performed by
        a holder of valid authority. [Corrected 2026-11-26.]
        """
        prev = GENESIS_LINK
        for ev in self.events[item_id]:
            if ev.item_id != item_id:                  # brief 09
                return False
            if hashlib.sha256(ev.canonical()).digest() != ev.event_digest:
                return False
            if self._link(prev, ev.event_digest, ev.attribution_proof) != ev.chain_link:
                return False
            prev = ev.chain_link
        return True

    def verify_record(self, item_id: str,
                      public_keys: Dict[str, Ed25519PublicKey]) -> dict:
        """NFR-12, SCOPED 2026-11-17 TO INCLUDE PER-EVENT ATTRIBUTION.

        One pass over the chain: per event, recompute the digest, recompute the chain link, and
        verify `attribution_proof` against the released key set.

        COST IS O(N x |keys|), NOT LINEAR IN N [corrected 2026-11-18, finding J2-068, carrying
        the J2-049 amendment into this docstring]. Attribution is found by TRIAL VERIFICATION:
        the credential that signed an event is not recorded on the event - recording it is
        exactly the foreign key FR-12 forbids - so the loop below tries each released key in
        turn until one verifies. That is up to |keys| signature verifications per event, so N x
        |keys| for the record. It is linear in N only FOR A FIXED CUSTODIAN SET; where the
        custodian set grows with N it is quadratic. The earlier wording here said "linear in N -
        N signature verifications is linear in N", which described neither the loop below nor
        the amended NFR-12, and is superseded. See REQUIREMENTS-2026-11-17.md NFR-12 and
        MODEL-08-ARCHITECTURE-2026-11-17.md.

        `public_keys` IS REQUIRED, AND THAT IS DELIBERATE. Whole-record attribution cannot be
        performed without one public key per custodian in the chain (established by run 3,
        analysis/custody_sim/probe_wholerecord_attribution.py), so the API makes that cost
        structurally visible rather than hiding it behind a default. Supplying this key set is what
        escalates the FR-12 residual from per-custodian to per-chain, and it is disclosed as such.

        Returns a dict. THREE-STATE REPORT, confirmed by researcher ruling 2026-11-17 - the
        ambiguous key "unattributed" no longer exists:

            integrity              bool - digests and links hold for every event, and every
                                          event names this item (brief 09)
            attributed             list - per event: credential_id, NO_HOLDER, or None
            attributed_indices     list - indices attributed to a credential
            attributed_count       int
            no_holder              list - indices with NO binding, NO proof and outcome refused
                                          (B'): a refusal against an unknown credential. Nothing
                                          to attribute, and LEGITIMATE.
            no_holder_count        int  - a court must see this, not have it folded away
            no_key_verifies        list - *** THE RED FLAG *** indices that HAVE a binding and a
                                          proof which NO released key verifies - and, since B'
                                          (brief 06), any event lacking binding or proof that is
                                          not a no-binding, no-proof refusal
            no_key_verifies_count  int
            event_count            int
            ok                     bool - integrity AND no red-flag events

        `ok` deliberately does NOT fail on no_holder events: a legitimate refusal must not spoil
        the record, and folding the two together would destroy the red-flag signal.
        """
        prev = GENESIS_LINK
        integrity = True
        attributed: List[Optional[str]] = []

        for ev in self.events[item_id]:
            # Brief 09: an event naming another item breaks this record's integrity.
            if ev.item_id != item_id:
                integrity = False
            if hashlib.sha256(ev.canonical()).digest() != ev.event_digest:
                integrity = False
            if self._link(prev, ev.event_digest, ev.attribution_proof) != ev.chain_link:
                integrity = False
            # Brief 06, A: the proof is checked against the predecessor link OF THE RECORD AS
            # PRESENTED - the same value verify_hop() reads.
            pred = prev
            prev = ev.chain_link

            # *** J2-051 FORCED A THREE-WAY DISTINCTION, AND IT SHARPENS THE REPORT. ***
            # Removing the sentinel means some events have NO binding at all, and lumping those
            # together with "has a binding that no released key verifies" would destroy the one
            # signal that matters - an intact chain containing an event nobody can be held to.
            #   NO_HOLDER   - no binding, no proof, outcome refused (B'): a refusal against an
            #                 unknown credential. Nothing to attribute, and legitimate.
            #   <cid>       - attributed to that credential.
            #   None        - a proof no released key verifies, or any other event lacking a
            #                 binding or a proof (B'). *** THIS IS THE RED FLAG. ***
            # B' (brief 06, closes J2-065): NO_HOLDER ONLY for no binding AND no proof AND
            # outcome refused. Anything else lacking a verifying proof is the red flag (None):
            # a stripped proof on an accepted event OR on a signed refusal, a binding-less
            # accepted event, or a proof with no binding.
            if ev.holder_binding is None and ev.attribution_proof is None \
                    and ev.outcome == "refused":
                attributed.append(NO_HOLDER)
                continue
            if ev.holder_binding is None or ev.attribution_proof is None:
                attributed.append(None)
                continue

            who = None
            signed = self._signed_message(ev.event_digest, ev.holder_binding, pred)
            for cid, pk in public_keys.items():
                try:
                    pk.verify(ev.attribution_proof, signed)
                    who = cid
                    break
                except InvalidSignature:
                    continue
            attributed.append(who)

        # *** THREE-STATE REPORT, CONFIRMED BY RESEARCHER RULING 2026-11-17. ***
        # The ambiguous key "unattributed" is GONE. A court must be able to see how many
        # NO_HOLDER events a record holds rather than have them folded away, and the red flag
        # must have a name that says what happened.
        no_key_verifies = [i for i, w in enumerate(attributed) if w is None]
        no_holder = [i for i, w in enumerate(attributed) if w is NO_HOLDER]
        attributed_idx = [i for i, w in enumerate(attributed)
                          if w is not None and w is not NO_HOLDER]
        return {
            "integrity": integrity,
            "attributed": attributed,                       # per event: cid | NO_HOLDER | None
            "attributed_indices": attributed_idx,
            "attributed_count": len(attributed_idx),
            # No binding, no proof, refused (B'): a refusal against an unknown credential. Nothing
            # to attribute, and legitimate. Surfaced with its own count so it cannot be folded away.
            "no_holder": no_holder,
            "no_holder_count": len(no_holder),
            # *** THE RED FLAG: a proof no released key verifies, or an event lacking a binding or a
            # proof that is not a legitimate no-holder refusal (B'). ***
            "no_key_verifies": no_key_verifies,
            "no_key_verifies_count": len(no_key_verifies),
            "event_count": len(attributed),
            "ok": integrity and not no_key_verifies,
        }

    def resolve(self, item_id: str, index: int, public_key: Ed25519PublicKey) -> bool:
        """Attribution resolved ON AUTHORITY: check the proof against a released key.

        This is also where the FR-12 residual lives, and the residual is demonstrated
        rather than argued in test_residual_is_real_cross_item_linkability.
        """
        chain = self.events[item_id]
        ev = chain[index]
        prev = chain[index - 1].chain_link if index > 0 else GENESIS_LINK
        if ev.item_id != item_id:                      # brief 09
            return False
        if ev.holder_binding is None or ev.attribution_proof is None:
            return False
        # Brief 09a (J2-410): verify over the digest RECOMPUTED from the event's fields, never the
        # stored one - otherwise relabelling only item_id on a foreign event passed this check.
        digest = hashlib.sha256(ev.canonical()).digest()
        if digest != ev.event_digest:
            return False
        try:
            public_key.verify(ev.attribution_proof,
                              self._signed_message(digest, ev.holder_binding, prev))
            return True
        except InvalidSignature:
            return False


def build_chain(n_hops: int, seed: int = 20261117,
                item_id: str = "ITEM-0001") -> Tuple[CustodyChain, str]:
    """A chain of n_hops accepted transfers, deterministic for a given seed."""
    c = CustodyChain(seed=seed)
    c.recognise_issuer("ISS-1")
    c.issue_credential("CRED-1", "ISS-1", "any",
                       {"actions": "seize,transfer,examine,store"}, issued_at=0)
    c.register_item(item_id, intake_at=0, intake_place="scene")
    for i in range(n_hops):
        c.handle(item_id, "CRED-1", "transfer", "lab-%d" % i, occurred_at=i + 1)
    return c, item_id
