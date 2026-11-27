# credential-bound-custody-sim

A small Python simulation of a **credential-bound chain of custody for digital evidence**. It is the evaluation
instrument for a study of credential-bound chain of custody for digital evidence (2026).

The simulation tests a design. It is not a working custody system. It runs on generated test data only and holds
no personal data.

## What it does

Each evidence item has an append-only, hash-chained record of handling events. For each event the simulation
computes four things:

- **an event digest**: SHA-256 over a canonical serialisation of the event's fields, the proof excepted;
- **a chain link**: SHA-256 over the previous link, the digest and the proof;
- **a holder binding**: HMAC-SHA256 under a secret the holder keeps, over the item and event identifiers;
- **an attribution proof**: an Ed25519 signature by the custodian over the digest, the binding and the previous link.

The code checks authority at each handover and refuses and records handling on a revoked credential. It verifies
a single hop or a whole record, and for each event it reports one of three attribution states: attributed, no
holder, or no key verifies.

**Known limit, also stated in the paper:** a change made after the last signed event is not detected, so the
design can show a record intact up to its last signed event but cannot show that the record is complete.

## Version

Every result in the paper comes from this version of `analysis/custody_sim/chain.py`:

```
SHA-256 4a0b988963733b5d42005e73e96be276f31a7f9de279df1c8d232c106c62f08c
```

The paper cites the first eight characters, `4a0b9889`.

Code comments use the requirement IDs from Tables 3.1 and 3.2 of the paper, and labels from the study's development log; the files are kept byte-identical to those that produced the paper's results.

To check your copy:

```
python -c "import hashlib;print(hashlib.sha256(open('analysis/custody_sim/chain.py','rb').read()).hexdigest())"
```

## Requirements

- Python 3.13 (tested on 3.13.7)
- `cryptography` 50.0.2 (Ed25519)

```
pip install cryptography==50.0.2
```

## Running the tests

From the repository root:

```
python -I -B analysis/custody_sim/test_custody_sim.py
python -I -B analysis/custody_sim/test_cross_item_substitution.py
python -I -B analysis/custody_sim/test_rebuilt_chain.py
python -I -B analysis/custody_sim/test_rebuilt_chain_cases.py
python -I -B analysis/custody_sim/test_signed_link_cases.py
```

Each script prints its own result and exits 0. Expected final lines:

| Script | Expected result |
|---|---|
| `test_custody_sim.py` | `26 test(s), 26 passed, 0 failed` |
| `test_signed_link_cases.py` | `15 cases, 15 as expected, 0 differ` |
| `test_rebuilt_chain.py`, `test_rebuilt_chain_cases.py` | every alteration is detected, including by a writer who recomputes the links |
| `test_cross_item_substitution.py` | every substitution of another item's record is rejected |

`test_rebuilt_chain.py` and `test_cross_item_substitution.py` were written to show faults in earlier versions of
the design, and their printed predictions describe that earlier behaviour. On this version every case they try
is detected, so they report `REFUTED` and `3 of 6 readings as predicted`. **That output is the expected,
correct result.**

## Reproducing the position sweep

```
python -I -B analysis/custody_sim/sweep_positions.py
```

The sweep applies each kind of alteration at every position on three ten-event test chains. It rewrites
`outputs/tables/custody-sim-position-sweep-2026-11-26.csv`, and the new file is byte-identical to the one in
this repository.

## Result tables

| File | What it holds |
|---|---|
| `outputs/tables/custody-sim-position-sweep-2026-11-26.csv` | 139 alteration cases. For each: chain, alteration, position, predicted and observed detection, and the verifier's readings. |
| `outputs/tables/custody-sim-measurements-02-2026-11-17.csv` | Verification cost by record length: one hop, and the whole record. |
| `outputs/tables/custody-sim-measurements-03-keys-2026-11-18.csv` | Whole-record verification cost by the number of custodians' keys. |

The timings were measured on one machine. The paper reports only their shapes and ratios, and they should be
read the same way here. The scripts that produced the two timing tables are not included.

## Licence

MIT. See `LICENSE`.
