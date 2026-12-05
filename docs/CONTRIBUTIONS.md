# Team Contributions — SecureCharge

**Project:** MD5-to-SHA-3 Migration and Collision Risk Analysis in Legacy EV Firmware (PS #18)

| Member | Role | Area | Share |
|---|---|---|---|
| **Vedant Somani** | Team lead, security architect, hardware | Cryptography, SC2 protocol, gateway and backend, networking, crash recovery, Raspberry Pi deployment | ~55% |
| **Utkarsh** | Research and analysis | MD5 collision study, attack catalogue, billing and risk analysis, benchmarks, paper | ~30% |
| **Member 3** | Demo and tooling | Streamlit dashboard, CLI and demo scripts, CI, demo guide | ~15% |

Each member wrote the tests for their own modules, and everyone reviewed each other's code.

---

## 1. Vedant Somani — Core system and hardware setup

**Built:** the secure replacement for MD5, the networking and recovery layers, and the full Raspberry Pi deployment.

### Cryptography and protocol

| Files | What they do |
|---|---|
| `securecharge/crypto.py`, `keys.py` | HMAC-SHA3-256 tagging, constant-time comparison, per-charger key management and key IDs (`kid`) |
| `securecharge/security.py`, `verdict.py` | Verification pipeline: checks the tag, timestamp window, nonce reuse and downgrade, then returns an accept/reject verdict with a reason |
| `securecharge/messages.py`, `serialization.py`, `protocol.py` | OCPP 1.6 message model (Start/StopTransaction, MeterValues, Heartbeat, BootNotification), canonical serialization so the tag covers exact bytes, and the SC2 outer envelope |
| `securecharge/legacy.py` | Model of the old keyless MD5 checksum, kept so we can show why it fails |
| `securecharge/gateway.py` | Charger-side gateway that wraps an unchanged OCPP CALL in the SC2 envelope |
| `securecharge/backend.py` | CSMS security adapter: authenticate, validate, then pass the original CALL to a standard OCPP parser |
| `securecharge/hashlab.py` | MD5, SHA-1, SHA-256 and Keccak/SHA-3 written from RFC 1321, FIPS 180-4 and FIPS 202, with internal state exposed |
| `securecharge/length_extension.py` | Shows `H(secret || m)` extends for MD5/SHA-1/SHA-256 but not SHA3-256: the technical reason to pick SHA-3 |
| `securecharge/inband.py`, `interop.py` | SC2-DT: the tag carried in a standard OCPP 1.6 DataTransfer, so an unmodified CSMS keeps working; tested against an independent OCPP library over WebSockets |
| `securecharge/firmware.py` | Firmware manifest upgrade: Ed25519-signed SHA3-256 manifest with anti-rollback |

### Networking, storage and recovery

| Files | What they do |
|---|---|
| `securecharge/network.py`, `transport.py` | Real WebSocket transport carrying CALL / CALLRESULT / CALLERROR |
| `securecharge/storage.py` | Durable storage with atomic transactions: nonce and billing are committed or rolled back together, giving one bill per transaction |
| `securecharge/resilience.py`, `blackbox.py` | Sealed custody journal (HMAC-SHA3 chain) that survives outages and lost replies, with idempotent retry recovery |

### Hardware setup (Raspberry Pi)

| Files | What they do |
|---|---|
| `securecharge/pki.py` | Certificate creation and checks for mutual TLS |
| `securecharge/pilot.py`, `deployment.py`, `clock.py`, `charger.py` | Pi gateway pilot with mutual TLS, a simulated charger and a controllable clock |
| `deploy/pi/install.sh`, `selftest.sh`, `uninstall.sh` | One-command Pi installer: service account, venv, keys, lab certificates, systemd services, and a post-install self-test |
| `deploy/securecharge-*.service` | Hardened systemd services for the gateway, backend and dashboard, configured from one env file |
| `securecharge/indicator.py`, `securecharge/selftest.py` | GPIO status LEDs (accepted / rejected / waiting during an outage), and the deployment self-test |
| `scripts/run_pilot.py`, `scripts/measure_pi.py` | Black-box fault experiment and on-board measurements |
| `docs/RASPBERRY_PI.md`, `docs/PILOT.md` | Pi 4 deployment guide (wiring, install, outage demo, laptop/Pi split) and pilot guide |

### Design docs

`docs/ARCHITECTURE.md`, `docs/SECURITY_MODEL.md`, `docs/REQUIREMENTS.md`: system design, threat model and requirements.

**Tests:** `test_crypto.py`, `test_messages.py`, `test_serialization.py`, `test_backend.py`, `test_security_legacy.py`, `test_hardening.py`, `test_state_machine.py`, `test_network.py`, `test_storage_scoping.py`, `test_resilience.py`, `test_blackbox.py`, `test_deployment.py`, `test_pi_deploy.py`, `test_hashlab.py`, `test_length_extension.py`, `test_inband.py`

**Key points to explain in the viva:**
- Why a **keyed** HMAC is required. A plain SHA-3 hash can be recomputed just as easily as MD5, so swapping the hash alone does not help.
- Why OCPP 1.6 needs an **outer envelope** or **DataTransfer**: 1.6 has no `customData` slot and its schemas set `additionalProperties: false`, so the payload stays byte-for-byte unchanged. With SC2-DT even an unmodified CSMS keeps working: it answers `UnknownVendorId`.
- **Why SHA-3 and not SHA-256:** `securecharge length-extension`. A secret-prefix tag extends for every Merkle-Damgard hash; the SHA-3 sponge hides its 512-bit capacity.
- **Downgrade protection:** once a charger sends one signed message, it is enrolled, and unsigned messages from it are rejected from then on.
- **Lost-reply recovery:** the backend commits the bill, the reply is dropped, the journal reopens and the request is retransmitted, and there is still exactly one bill.
- **Mutual TLS on the Pi:** the charger's certificate URI SAN must match its URL, and anonymous or mismatched clients are refused.

---

## 2. Utkarsh — Collision research, attacks and analysis

**Built:** the evidence that MD5 is broken, the test cases showing the fix works, and the measurements.

| Files | What they do |
|---|---|
| `securecharge/collision.py`, `collision_lab.py` | Uses the **published Wang–Yu MD5 collision pair** (no new collisions are generated) to show two different meter records with the same MD5 |
| `securecharge/attacks.py`, `scenarios.py` | Catalogue of tamper, replay, downgrade and stale-message test vectors, each asserting that the secure backend rejects it |
| `securecharge/targeted.py` | Targeted substitution: published pair + common suffix + selector bit, so the attacker picks both readings (INR 150.00 vs INR 1.20 with a genuine collision) |
| `securecharge/billing.py` | Tariff model behind the INR 150.00 vs INR 1.20 (recomputation and targeted collision) and INR 150.00 vs INR 148.46 (raw collision) comparisons |
| `securecharge/riskanalysis.py` | Risk inventory plus a computed attack-feasibility matrix (capability x hash, literature costs) |
| `securecharge/benchmark.py`, `research.py` | Latency benchmarks for MD5 / SHA-1 / SHA-256 / SHA3-256 / HMAC-SHA3 and the end-to-end pipeline |
| `artifacts/final/`, `scripts/verify_artifacts.py` | Reproducible results (CSV, JSON, plots) and a checker that confirms they match the code |
| `docs/PAPER.md`, `docs/references.bib`, `scripts/build_paper.py`, `output/pdf/` | Research paper and its PDF build |

**Tests:** `test_collision.py`, `test_collision_lab.py`, `test_scenarios.py`, `test_properties.py` (Hypothesis property tests), `test_targeted.py`, `test_riskanalysis.py`

**Key points to explain in the viva:**
- Without a key, MD5, SHA-1, SHA-256 and SHA3-256 can **all** be forged by recomputing the checksum.
- The real collision: two different 128-byte inputs share MD5 `79054025255fb1a26e4bc422aef54eb4`.
- Why a common suffix keeps the collision (equal chaining values after block 2), and how a selector bit makes it targeted.
- The feasibility matrix: a SHA3-256 swap closes 6 of 9 rows, SHA-256 closes 5; recomputation needs a key.
- The cost of HMAC-SHA3 measured in the benchmarks, and why it is small enough for a gateway.

---

## 3. Member 3 — Dashboard, CLI and demo

**Built:** the user-facing demo layer and the automated test run.

| Files | What they do |
|---|---|
| `dashboard.py`, `.streamlit/config.toml` | Streamlit dashboard that shows the demo, collision, benchmark and risk results, plus a live tab that reads the running Pi backend |
| `securecharge/cli.py`, `__main__.py`, `walkthrough.py` | CLI: `python -m securecharge demo|collision|risk|ps-check|hash-lab|targeted|compat|...`; `ps-check` re-derives every PS claim |
| `scripts/run_demo.py` | One-command demo runner for the presentation |
| `.github/workflows/ci.yml` | CI that runs the full test suite on every push |
| `docs/DEMO_GUIDE.md` | Step-by-step guide for presenting the demo |

**Tests:** `test_dashboard.py`, `test_cli_pilot.py`

**Key points to explain in the viva:**
- What each dashboard tab shows, and how it calls the core library.
- How to run the full demo and the CI pipeline.

---

## How the parts connect

```
Utkarsh: shows MD5 is broken  ──►  Vedant: builds the HMAC-SHA3 fix and runs it on the Pi  ──►  Member 3: dashboard and demo
  (collision, attacks, risk)         (crypto, protocol, network, recovery, hardware)              (UI, CLI, CI)
                        └──────────── Utkarsh measures it, and the paper reports the results ────────────┘
```
