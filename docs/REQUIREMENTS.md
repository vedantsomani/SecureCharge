# Problem statement to implementation and evidence

| PS element | Implementation | Reproducible evidence | Boundary |
|---|---|---|---|
| MD5 | `crypto`, `legacy`, `collision`, `hashlab` (from RFC 1321) | Known answers, published pair, chaining values meet after block 2 | MD5 use is modeled vendor behavior |
| SHA-1 | `hashlab` (FIPS 180-4), legacy comparison, benchmarks | Equals hashlib; secret-prefix tag extends | No SHA-1 collision generated; costs cited |
| SHA-256 | `hashlab` (FIPS 180-4), record comparison, HMAC benchmark | Different record digests; checksum still forgeable; prefix-MAC extends | Secure as HMAC; only the secret-prefix construction breaks |
| SHA-3 / Keccak | `hashlab` Keccak-f[1600] sponge (SHA3-256/512, SHAKE, Keccak-256), HMAC-SHA3-256 | Equals hashlib and FIPS vectors; 512-bit capacity blocks extension | Raw Keccak-256 differs only in padding suffix (0x01 vs 0x06) |
| Legacy EV firmware retrofitting | Charger-local Raspberry Pi gateway + CSMS adapter | Installed on a Pi 4: self-test 5/5, `ps-check` 11/11, three runs in `artifacts/pi-run-0*`, outage with one bill in `artifacts/pi-deployment` | Simulated charger; power-cut, LEDs and Pi/laptop split not yet run |
| OCPP 1.6 message formats | Strict independent action schemas, CALL and responses | Original frame unchanged after unwrap; real WebSockets | Five actions, not full CSMS certification |
| Targeted collision risk | MVR-128 (raw pair) and MVR-2 (pair + suffix + selector) in SignedData; FWC-1 firmware manifest | `targeted`: INR 150.00 vs INR 1.20 under one pinned MD5; `firmware`: twin installed by MD5 bootloader | Synthetic formats; needs a selector fixed before pinning; JSON itself does not collide |
| Collision risk analysis | `riskanalysis` inventory + capability-by-hash feasibility matrix | SHA3-256 closes 6/9 rows, SHA-256 5/9; recomputation needs a key | Literature costs, not measured here |
| Backward-compatible integrity upgrade | SC2 outer envelope, and SC2-DT in standard DataTransfer | 10-case compatibility matrix; independent `ocpp` library accepts every protected CALL over WebSockets | Unmodified CSMS keeps working but gains no protection; one library tested |
| Security improvement | Identity/MAC/freshness/replay + monotonic policy | Mutations, concurrency, restart, rotation, fault tests | Trusted local source, clocks, keys and backend |
| Research evaluation | Raw samples, intervals, metadata, figures, manifests | `research --out ...` and artifact verifier | Single-host bootstrap, not fleet/hardware extrapolation |
| Real deployment pilot | Mutual TLS, certificate/URL/key binding, bounded connections and buffers | Actual TLS identity and rate/capacity tests | Private lab CA; full PKI lifecycle/certification pending |
| Distinctive recovery contribution | Pi custody journal, authenticated replies and durable forwarding | Actual outage/lost-reply/reopen experiment; separate abrupt child-process exit test | No invented offline acceptance; real charger retry behavior must be validated |
| Evidence integrity | Domain-separated SHA-3 HMAC chain and exported anchor | Record modification/reordering and suffix rollback tests | Protected keys and independent anchors; no non-repudiation |

## Claims that should not appear in the submission

- "OCPP 1.6 customData is an official extension slot."
- "Recomputing MD5 is a collision or second-preimage attack."
- "The full JSON collision was generated." The experiment hashes decoded records.
- "SHA-1 is safe because it distinguishes the Wang-Yu MD5 pair."
- "HMAC-SHA-256 suffers from secret-prefix length extension." Only `H(secret‖m)` does.
- "MVR-2, FWC-1 or LCFG-1 are real vendor formats." They are synthetic models.
- "We computed new MD5 collisions." Only the published blocks plus a common suffix are used.
- "An unmodified CSMS is protected by SC2-DT." It keeps working; it does not verify.
- "The audit log is tamper-proof" or "gateway signatures prove truthful meters."
- "Published / peer reviewed / Pi tested" without that corresponding evidence.

## Acceptance checklist

Run `python -m securecharge ps-check` (all claims must PASS), tests and formatting checks, reproduce loopback, generate a fresh artifact
directory, verify all manifest hashes, inspect both figures and the paper PDF,
and execute `scripts/measure_pi.py` on the actual board before inserting Pi claims.
