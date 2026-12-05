# Presentation and viva guide

## Seven-minute walkthrough

| Time | Demonstration | Claim to say aloud |
|---|---|---|
| 0:00-0:45 | Problem statement and trust-boundary diagram | Legacy retrofit; MD5 is modeled vendor behavior, not an OCPP requirement |
| 0:45-1:45 | **Targeted collision** tab: type any two kWh values | Same pinned MD5, attacker-chosen readings, INR 150.00 vs INR 1.20; SHA3-256 and SC2 reject |
| 1:45-2:15 | **Crypto core** tab: chaining trace + length extension | Pair meets after block 2 (why suffixes work); `H(secret‖m)` extends for MD5/SHA-1/SHA-256, not SHA3-256 |
| 2:15-2:45 | INR 150 vs INR 1.20 checksum-forgery demo | Recomputing an unkeyed checksum is a different vulnerability; only a key fixes it |
| 2:45-3:30 | **OCPP compatibility** tab: SC2-DT matrix, run third-party interop | Unmodified CSMS answers UnknownVendorId and keeps billing; no customData, no parser change |
| 3:30-4:30 | Replay, charger relabel, downgrade | Signed identity + nonce + durable enrollment; failures have named reasons |
| 4:30-5:30 | Network demo and concurrent/restart/fault tests | Real WebSockets, cached retry, atomic state, one bill per transaction |
| 5:30-6:30 | Evidence tab: select `pi-run-01`, then the Pi's own dashboard | Measured on the board: ~7 ms per request, mostly the backend database commit; SHA3-256 only 1.1x SHA-256 on a Pi |
| 6:30-7:00 | Limitations and research contribution | Experimental artifact and hash-boundary analysis, not a new hash/MAC or vendor exploit |

## Likely viva questions

**Why not replace MD5 with a SHA3 checksum?** Anyone who edits an unkeyed message
can recompute any checksum. Collision resistance and message authentication solve
different problems. The retrofit needs a MAC or signature.

**Did you run it on real hardware?** Yes, on a Raspberry Pi 4 with the real
installer and systemd services. On the board the self-test passes 5/5, `ps-check`
11/11 and all 162 tests. Three measurement runs give a 7.1-7.3 ms request median
with no throttling, and a backend outage ended with exactly one bill. The charger
is still simulated, and the power-cut test has not been done.

**Isn't SHA-3 too slow for a small gateway?** On the Pi it is the opposite of what
desktop numbers suggest. The Pi 4's CPU has no SHA instructions, so SHA3-256 costs
only 1.1 times SHA-256 there (4.6 times on the laptop, which accelerates SHA-256 in
hardware). HMAC-SHA3-256 of a message takes about 14 µs. The backend stage, which
ends in a database commit to the SD card, takes about 6 ms, so storage, not
hashing, sets the cost.

**Why SHA-3 rather than SHA-256 HMAC?** As HMAC both are secure; we never claim
HMAC-SHA-256 is broken. The difference shows up in the legacy constructions a
retrofit inherits: `securecharge length-extension` forges a `H(secret‖m)` tariff push
without the key for MD5, SHA-1 and SHA-256, because their digest is the final
chaining value. SHA3-256 outputs 256 of 1600 sponge bits and keeps a 512-bit
capacity hidden, so the same construction does not extend. The feasibility matrix
counts it: SHA3-256 closes 6 of 9 inventory rows, SHA-256 closes 5.

**Where is the collision?** In the decoded vendor record, with a fixed expected MD5.
The base64 text and full JSON are different and do not collide. MVR-2 starts with
the published 128-byte blocks; their MD5 chaining values are equal after block 2
(Crypto core tab), so any common suffix keeps the collision. A selector bit in the
differing bytes picks which suffix register is billed. The formats are synthetic.

**Did you compute a collision?** No. Only the published Wang-Yu blocks plus a common
suffix. Computing fresh identical-prefix MD5 collisions takes seconds (~2^16
compressions), so the attack does not depend on reusing this pair.

**Who can mount the targeted attack?** Whoever prepares the record or image before
its MD5 is pinned (insider, supply chain). An outsider cannot match an honest
record's MD5: that is a second preimage, still about 2^123.

**Did you implement the hashes yourselves?** For analysis, yes: `hashlab.py` from
RFC 1321, FIPS 180-4 and FIPS 202, constants derived (cube/square roots of primes,
the Keccak LFSR), equal to hashlib in property tests. The security path uses hashlib.

**Is this truly backward-compatible?** Yes, at two levels. With SC2-DT the tag rides
in a standard OCPP 1.6 DataTransfer; an unmodified CSMS answers `UnknownVendorId`
and bills the unchanged CALL. We ran it against an independent OCPP library with
strict schema validation over real WebSockets. An old backend of course cannot
enforce a MAC it does not understand; it keeps working, it is not protected. We
claim parser compatibility for our action profile, not certification or every
charger's behavior.

**How can a retry work if you block replay?** A recorded exact envelope is rejected.
A trusted gateway can wrap an identical request with a new nonce, which returns
the retained request result without repeating business effects.

**What happens if the database fails?** The request's nonce, effects, cached facts,
enrollment and audit record are one transaction. Fault injection verifies rollback.
A failed request can be retried with its original envelope if it remains fresh.

**Does the gateway prove the meter is honest?** No. It proves an authorized key
holder authenticated the message after the trusted local measurement boundary.

**Is this research novelty?** The contribution is the reproducible integration,
explicit decoded-record attack boundary and migration/accounting evaluation.
HMAC-SHA3-256, nonce replay guards and gateways are established techniques. Novelty
and suitability for a venue need supervisor and related-work review.

## Distinctive live demonstration: the charging black box

Run `python scripts/run_pilot.py`, then open **Pi black box**. Explain the harder
real-world question: "If a charger loses connectivity and the bill commits but
the acknowledgement disappears, can we recover one bill and verify its custody?"
Show the actual mutual-TLS experiment's pending request, lost acknowledgement,
reopened journal, one bill, authenticated receipt and rejected storage mutation.

For a physical Pi demonstration, follow `PILOT.md` and use separate backend,
gateway and charger terminals. Stop/restart the backend during a confirmed
session. Show the Pi's retained request and recovered receipt, then export an
independent anchor. State that this preserves custody/reconciliation and does
not invent offline authorization. Explain why a locally kept hash chain cannot
detect complete rollback without an independent anchor, and why symmetric evidence
is not non-repudiation. These limits are part of the security argument.

The contribution is the evaluated integration of collision boundaries, parser
compatibility, authenticated custody and accounting recovery. Do not claim that
the underlying techniques are unprecedented or that other students cannot reproduce them.

## Presentation preparation

Use `python scripts/run_demo.py`. Keep a fresh terminal for the network demo and
the recorded artifact directory available offline. Pi timing values in slides must
come from `artifacts/pi-run-01` to `pi-run-03`, which were measured on the board. The
paper draft must list your real authors/affiliation and describe only measured results.
