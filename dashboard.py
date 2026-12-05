"""SecureCharge research dashboard: python -m streamlit run dashboard.py."""

from __future__ import annotations
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import sqlite3
import pandas as pd
import streamlit as st
from securecharge import collision, collision_lab, firmware, hashlab, inband, length_extension, riskanalysis, targeted
from securecharge.backend import Mode, SecureCsms
from securecharge.clock import FakeClock
from securecharge.gateway import MigrationGateway
from securecharge.keys import Keyring
from securecharge.legacy import CHECKSUM_LABELS, add_legacy_integrity
from securecharge.messages import example_start, example_stop, format_inr, price_for
from securecharge.scenarios import TITLES, Attack, Lab, run, run_all
from securecharge.storage import Store

st.set_page_config(page_title="SecureCharge Research Lab", page_icon="⚡", layout="wide")
st.markdown(
    """<style>
.block-container {padding-top:2rem; max-width:1440px;}
[data-testid="stMetric"] {border:1px solid #22394b; border-radius:12px; padding:16px;}
[data-testid="stSidebar"] {border-right:1px solid #22394b;}
.eyebrow {font:600 12px monospace;letter-spacing:.18em;color:#2dd4bf;margin-bottom:.6rem;}
.hero {font-size:46px;font-weight:750;letter-spacing:-.04em;line-height:1.1;margin:0;}
.subtitle {color:#94a3b8;font-size:17px;max-width:900px;line-height:1.6;margin-top:12px;}
</style>""",
    unsafe_allow_html=True,
)


def verdict_box(lane):
    if not lane.applicable:
        st.info("Not applicable: " + lane.note)
    elif lane.fooled:
        st.error("Forgery accepted — " + lane.note)
    elif lane.accepted:
        st.success("Accepted — " + lane.note)
    else:
        st.info("Rejected — " + lane.note)
    st.caption(lane.detail)


def attack_tab(lab):
    st.subheader("Watch an integrity decision change the bill")
    attack = st.selectbox("Scenario", list(Attack), format_func=lambda a: TITLES[a])
    result = run(attack, lab)
    a, b, c = st.columns(3)
    a.metric("Honest session", format_inr(result.honest_paise), "12.5 kWh delivered")
    b.metric("Forgery target", format_inr(result.forged_paise), "Checksum recomputation experiment")
    c.metric("Secure outcome", result.secure.reason)
    left, right = st.columns(2)
    with left:
        st.markdown(f"**Legacy · {CHECKSUM_LABELS[lab.algorithm]} checksum**")
        verdict_box(result.legacy)
    with right:
        st.markdown("**SC2 · HMAC-SHA3-256**")
        verdict_box(result.secure)
    st.caption(
        "Attack is applied after gateway signing. A forged measurement before a trusted gateway is outside this defense."
    )
    with st.expander("Inspect original and delivered transport envelopes"):
        x, y = st.columns(2)
        x.code(json.dumps(result.secure.honest, indent=2), language="json")
        y.code(json.dumps(result.secure.delivered, indent=2), language="json")
    rows = run_all(lab)
    st.dataframe(
        pd.DataFrame(
            [
                {
                    "Scenario": r.title,
                    "Legacy": r.legacy.reason,
                    "Legacy fooled": r.legacy.fooled,
                    "Secure": r.secure.reason,
                    "Secure fooled": r.secure.fooled,
                }
                for r in rows
            ]
        ),
        hide_index=True,
        width="stretch",
    )


def collision_tab():
    st.subheader("A genuine collision, carried by valid OCPP messages")
    st.warning(
        "MVR-128 is an explicit research model of vendor binary meter records. This is not a discovered vulnerability in real charger firmware."
    )
    r = collision_lab.report()
    a, b, c = st.columns(3)
    a.metric("MD5 of both decoded records", r["pinned_md5"][:12] + "…")
    b.metric("Meter reading difference", f"{r['honest_meter_stop'] - r['substituted_meter_stop']} Wh")
    c.metric("Secure substitution", r["secure_substitution_reason"])
    st.write(
        "The legacy verifier pins the MD5 of a 128-byte decoded record. The attacker substitutes the published colliding record without changing that pinned digest. Both records encode different meter counters and travel in schema-valid OCPP 1.6 SignedData samples."
    )
    st.info(
        "Hash boundary: decoded binary meter record. The base64 values and full JSON messages do not share the same MD5."
    )
    st.dataframe(
        pd.DataFrame(
            [
                {
                    "Input": "Honest A",
                    "meterStop": r["honest_meter_stop"],
                    "Bill": format_inr(r["honest_bill_paise"]),
                    "Pinned MD5 accepted": True,
                },
                {
                    "Input": "Substituted B",
                    "meterStop": r["substituted_meter_stop"],
                    "Bill": format_inr(r["substituted_bill_paise"]),
                    "Pinned MD5 accepted": True,
                },
            ]
        ),
        hide_index=True,
        width="stretch",
    )
    report = collision.analyse()
    st.dataframe(
        pd.DataFrame(
            [
                {"Algorithm": name, "Digest A": a, "Digest B": b, "Equal on this pair": a == b}
                for name, (a, b) in report.digests.items()
            ]
        ),
        hide_index=True,
        width="stretch",
    )
    left, right = st.columns(2)
    left.download_button("Download collision input A", report.a, "md5_collision_a.bin")
    right.download_button("Download collision input B", report.b, "md5_collision_b.bin")
    with st.expander("Schema-valid OCPP fixtures"):
        st.code(
            json.dumps({"honest": r["honest_ocpp"], "substitution": r["substituted_ocpp"]}, indent=2), language="json"
        )


@st.cache_data(show_spinner=False)
def _hash_lab_data():
    agreement = hashlab.agreement_with_hashlib()
    avalanche = {hashlab.LABELS[a]: hashlab.avalanche(a) for a in ("md5", "sha1", "sha256", "sha3_256")}
    return agreement, avalanche


def crypto_tab():
    st.subheader("The four hashes, written from the standards")
    st.write(
        "MD5 (RFC 1321), SHA-1 and SHA-256 (FIPS 180-4) and Keccak-f[1600] / SHA3-256 (FIPS 202) are implemented "
        "from scratch in `securecharge/hashlab.py`, with round constants derived rather than pasted. They expose the "
        "internal state that hashlib hides, which is what the collision and length-extension results depend on."
    )
    agreement, avalanche = _hash_lab_data()
    cols = st.columns(4)
    for col, (name, ok) in zip(cols, agreement.items()):
        col.metric(name, "matches hashlib" if ok else "MISMATCH", f"avalanche {avalanche[name][0]:.3f}")
    st.dataframe(
        pd.DataFrame(
            [
                {
                    "Hash": p.algorithm,
                    "Construction": p.construction,
                    "Digest bits": p.digest_bits,
                    "Block / rate bits": p.block_or_rate_bits,
                    "State hidden from the digest": p.hidden_state_bits,
                    "Length extension": "yes" if p.length_extension else "no",
                }
                for p in hashlab.profiles()
            ]
        ),
        hide_index=True,
        width="stretch",
    )
    text = st.text_input("Hash anything with the reference implementations", "StopTransaction meterStop=60500")
    data = text.encode("utf-8")
    st.dataframe(
        pd.DataFrame(
            [
                {
                    "Hash": label,
                    "Reference implementation": hashlab.reference_digest(name, data).hex(),
                    "Equals hashlib": hashlab.reference_digest(name, data) == hashlib.new(name, data).digest(),
                }
                for name, label in hashlab.LABELS.items()
            ]
        ),
        hide_index=True,
        width="stretch",
    )
    st.markdown("**Where the published MD5 pair meets: chaining value after each 64-byte block**")
    st.dataframe(
        pd.DataFrame(
            [
                {"Block": b, "Input A": x, "Input B": y, "Equal": x == y}
                for b, x, y in hashlab.collision_chaining_trace(collision.COLLISION_A, collision.COLLISION_B)
            ]
        ),
        hide_index=True,
        width="stretch",
    )
    st.caption("Once the chaining values are equal, any common suffix keeps them equal. The targeted attack uses this.")

    st.markdown("### Length extension: why SHA-3 rather than SHA-256")
    st.write(
        "Legacy firmware sometimes authenticates a configuration push as `tag = H(secret || body)`. For a "
        "Merkle-Damgard hash the tag is the final chaining value, so a longer message gets a valid tag without the "
        "secret. SHA3-256 never outputs its 512-bit capacity. HMAC defeats the extension for every hash; SC2 uses HMAC."
    )
    st.dataframe(
        pd.DataFrame(
            [
                {
                    "Hash": r.algorithm,
                    "State bits revealed": r.revealed_state_bits,
                    "State bits hidden": r.hidden_state_bits,
                    "Keyless extended tag accepted": r.forged_tag_verifies,
                    "Tariff after lenient parse": r.tariff_if_accepted or "-",
                    "Survives strict JSON": r.strict_json_parses,
                    "HMAC forged": r.hmac_forged_tag_verifies,
                }
                for r in length_extension.report()
            ]
        ),
        hide_index=True,
        width="stretch",
    )
    choice = st.selectbox("Inspect one extension", length_extension.ALGORITHMS, format_func=hashlab.LABELS.get)
    tag = length_extension.prefix_mac(choice, length_extension.DEMO_SECRET, length_extension.LCFG_BODY)
    appended, candidate = length_extension.extend(
        choice, tag, len(length_extension.DEMO_SECRET), len(length_extension.LCFG_BODY), length_extension.LCFG_SUFFIX
    )
    extended = length_extension.LCFG_BODY + appended
    accepted = length_extension.verify_prefix_mac(choice, length_extension.DEMO_SECRET, extended, candidate)
    left, right = st.columns(2)
    left.markdown("**Signed body (synthetic LCFG-1)**")
    left.code(length_extension.LCFG_BODY.decode(), language="text")
    left.caption(f"tag = {tag.hex()}")
    right.markdown("**Extended body, tag computed without the secret**")
    right.code(repr(extended), language="text")
    right.caption(f"candidate tag = {candidate.hex()}")
    (st.error if accepted else st.success)(
        f"{hashlab.LABELS[choice]} prefix-MAC check: {'ACCEPTED' if accepted else 'rejected'}"
        + (
            f"; lenient parser now applies tariff {length_extension.parse_lcfg(extended)['tariff_paise_per_kwh']}"
            if accepted
            else ""
        )
    )


def _hexdump(data: bytes, mark: int) -> str:
    rows = []
    for i in range(0, len(data), 16):
        cells = [f"[{b:02x}]" if i + j == mark else f" {b:02x} " for j, b in enumerate(data[i : i + 16])]
        rows.append(f"{i:04x}  " + "".join(cells))
    return "\n".join(rows)


def targeted_tab():
    st.subheader("Targeted: the attacker chooses both readings, MD5 stays the same")
    st.warning(
        "MVR-2 and FWC-1 are synthetic formats specified for this study. Only the published Wang-Yu blocks are used, "
        "extended by a common suffix; no collision is computed and no real product is claimed to use these formats."
    )
    left, right = st.columns(2)
    honest_kwh = left.number_input("Honest energy delivered (kWh)", 0.1, 500.0, 12.5, 0.1)
    forged_kwh = right.number_input("Substituted energy (kWh)", 0.0, 500.0, 0.1, 0.1)
    start = targeted.HONEST_START_WH
    honest_stop, forged_stop = start + round(honest_kwh * 1000), start + round(forged_kwh * 1000)
    a, b = targeted.build_pair(honest_stop, forged_stop)
    md5_equal = hashlib.md5(a).digest() == hashlib.md5(b).digest()
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Honest bill", format_inr(price_for(honest_stop - start)))
    m2.metric("Substituted bill", format_inr(price_for(forged_stop - start)))
    m3.metric("MD5 of the two records", "EQUAL" if md5_equal else "differ")
    m4.metric("SHA3-256 of the two records", "differ" if a != b else "EQUAL")
    st.write(
        "Byte 19 of the 128-byte seal block (bracketed) is where the published blocks differ: bit 7 selects the "
        "register bank. Both banks sit in the common suffix, so both values are chosen in advance."
    )
    c1, c2 = st.columns(2)
    c1.markdown("**Honest record**")
    c1.code(_hexdump(a, targeted.SELECTOR_OFFSET), language="text")
    c2.markdown("**Substituted record**")
    c2.code(_hexdump(b, targeted.SELECTOR_OFFSET), language="text")
    r = targeted.run(honest_stop, forged_stop, start)
    st.dataframe(
        pd.DataFrame(
            [
                {
                    "Check": "Legacy: pinned MD5 of the decoded record",
                    "Accepts the substitution": r.md5_pinned_accepts_both,
                },
                {
                    "Check": "Pinned SHA3-256 of the decoded record",
                    "Accepts the substitution": r.sha3_pinned_accepts_substitution,
                },
                {
                    "Check": "SC2 HMAC-SHA3-256 over the whole message",
                    "Accepts the substitution": r.sc2_substitution_reason == "ACCEPTED",
                },
            ]
        ),
        hide_index=True,
        width="stretch",
    )
    st.markdown("### The same weakness in a firmware manifest")
    fw = firmware.run()
    f1, f2, f3 = st.columns(3)
    f1.metric("Image MD5 equal", str(fw.md5_equal), f"gains {fw.honest_gain_ppm:,} vs {fw.substituted_gain_ppm:,} ppm")
    f2.metric("12.5 kWh is reported as", f"{fw.substituted_reported_wh} Wh", format_inr(fw.substituted_bill_paise))
    f3.metric("Legacy bootloader installs twin", str(fw.legacy_installs_substituted))
    st.success(
        f"Ed25519-signed SHA3-256 manifest: honest image {fw.secure_honest}, twin {fw.secure_substituted}, "
        f"same version again {fw.secure_replayed_old_version} (anti-rollback)."
    )


def fleet_tab(mode):
    st.subheader("Migrate a mixed fleet without losing enforcement")
    if "fleet_store" not in st.session_state:
        st.session_state.fleet_store = Store()
        st.session_state.fleet_keys = {cp: Keyring.generate(f"{cp}-v1", cp) for cp in ("CP-01", "CP-02")}
        st.session_state.fleet_tx = {}
    s = st.session_state.fleet_store
    cp = st.selectbox("Charge point", ["CP-01", "CP-02"])
    k = st.session_state.fleet_keys[cp]
    clock = FakeClock(1_790_000_900)
    b = SecureCsms(k, s, clock=clock, mode=mode)
    g = MigrationGateway(k, clock=clock)
    a, c, d = st.columns(3)
    a.metric("Charger policy", "Signed only" if s.security_required(cp) else "Awaiting migration")
    c.metric("Retained replay nonces", s.nonce_count())
    d.metric("Bills committed", len(s.ledger_rows()))
    buttons = st.columns(3)
    if buttons[0].button("Send signed start", width="stretch"):
        msg = add_legacy_integrity(example_start(unique_id=secrets.token_hex(8)))
        v = b.receive(g.process(msg.to_frame(), cp).frame, cp)
        if v.accepted:
            st.session_state.fleet_tx[cp] = v.facts["transaction_id"]
        st.session_state.fleet_last = v
        st.rerun()
    if buttons[1].button("Send unsigned start", width="stretch"):
        msg = add_legacy_integrity(example_start(unique_id=secrets.token_hex(8)))
        v = b.receive(msg.to_frame(), cp)
        if v.accepted:
            st.session_state.fleet_tx[cp] = v.facts["transaction_id"]
        st.session_state.fleet_last = v
        st.rerun()
    if buttons[2].button("Close current session", width="stretch"):
        tx = st.session_state.fleet_tx.get(cp)
        if tx is None:
            st.info("Open a session first.")
        else:
            msg = add_legacy_integrity(example_stop(transaction_id=tx, unique_id=secrets.token_hex(8)))
            v = b.receive(g.process(msg.to_frame(), cp).frame, cp)
            st.session_state.fleet_last = v
            if v.accepted:
                st.session_state.fleet_tx.pop(cp, None)
            st.rerun()
    last = st.session_state.get("fleet_last")
    if last:
        if last.accepted and last.legacy:
            st.warning("Accepted WITHOUT authentication: " + last.detail)
        elif last.accepted:
            st.success(last.label + ": " + last.detail)
        else:
            st.info(last.label + ": " + last.detail)
    st.caption(
        "A first accepted signed request enrolls its charger. Monitor/warn can accept only chargers that have not enrolled. Enrollment and billing are committed together."
    )
    st.dataframe(pd.DataFrame(s.audit_rows()), hide_index=True, width="stretch")
    st.download_button("Download fleet audit", json.dumps(s.audit_rows(), indent=2), "fleet-audit.json")


def protocol_tab():
    st.subheader("Parser compatibility has a precise boundary")
    st.code(
        "Legacy OCPP charger → trusted local adapter → SC2 authenticated transport\n                                                     ↓\n                  legacy OCPP parser ← unchanged CALL ← secure CSMS adapter",
        language="text",
    )
    call = example_start()
    from securecharge import security

    envelope = security.attach(add_legacy_integrity(call), Keyring.generate(), ts=1_790_000_900)
    left, right = st.columns(2)
    left.markdown("**The OCPP 1.6 parser receives**")
    left.code(json.dumps(call.to_frame(), indent=2), language="json")
    right.markdown("**The upgraded transport adapter receives**")
    right.code(json.dumps(envelope.to_frame(), indent=2), language="json")
    st.success("The unwrapped CALL is identical and independently schema-validated. No customData field is added.")
    st.caption(
        "The outer protocol is proprietary SC2. Both transport endpoints need adapters. Legacy parsers do not verify tags or gain protection on their own."
    )
    st.markdown("### Fully in-band option: SC2-DT over standard DataTransfer")
    st.write(
        "OCPP 1.6 requires a CSMS that does not know a `vendorId` to answer `UnknownVendorId`. The gateway sends the "
        "SC2 tag as a DataTransfer, then the unchanged CALL. An unmodified CSMS keeps working; an upgraded one "
        "verifies the same HMAC-SHA3-256 tag. Cost: one extra round trip per protected CALL."
    )
    st.dataframe(
        pd.DataFrame(
            [
                {
                    "Charger": c.charger,
                    "CSMS": c.csms,
                    "Scenario": c.scenario,
                    "DataTransfer reply": c.carrier_status,
                    "Result": c.outcome,
                    "Authenticated": c.authenticated,
                    "Bill": c.bill,
                }
                for c in inband.compatibility_matrix()
            ]
        ),
        hide_index=True,
        width="stretch",
    )
    sizes = inband.overhead_bytes()
    st.caption(
        f"StopTransaction: plain {sizes['plain_call']} B; outer SC2 envelope {sizes['sc2_envelope']} B; "
        f"SC2-DT adds a {sizes['sc2_dt_carrier']} B DataTransfer and one round trip."
    )
    if st.button("Run against an independent OCPP 1.6 library over WebSockets"):
        from securecharge import interop

        with st.spinner("Starting the third-party CSMS and the SecureCharge CSMS on localhost…"):
            st.session_state.interop_result = interop.run()
    if "interop_result" in st.session_state:
        rows = []
        for name, run in st.session_state.interop_result.items():
            if not isinstance(run, dict):
                continue
            for e in run["exchanges"]:
                carrier = e["carrier_reply"]
                rows.append(
                    {
                        "CSMS": name,
                        "Action": e["action"],
                        "Tag reply": carrier[2] if carrier[0] == 4 else carrier[2]["status"],
                        "Business CALL": "CALLRESULT" if e["call_reply"][0] == 3 else "CALLERROR",
                    }
                )
        st.dataframe(pd.DataFrame(rows), hide_index=True, width="stretch")
    st.markdown("### Outer-envelope transport walkthrough")
    if st.button("Run real localhost WebSocket walkthrough"):
        import asyncio
        from securecharge.network import loopback

        with st.spinner("Starting isolated loopback endpoints…"):
            st.session_state.network_result = asyncio.run(loopback())
    if "network_result" in st.session_state:
        st.json(st.session_state.network_result)


def evidence_tab():
    st.subheader("Raw measurements, provenance and research scope")
    root = Path(__file__).resolve().parent / "artifacts"
    result_files = sorted(root.glob("*/results.json")) if root.exists() else []
    if not result_files:
        st.info("Generate evidence: python -m securecharge research --out artifacts/run-01 --samples 200")
        return
    chosen = st.selectbox("Recorded experiment", result_files, format_func=lambda p: p.parent.name)
    r = json.loads(chosen.read_text(encoding="utf-8"))
    env = r["environment"]
    st.caption(f"{env['hardware_class']} · Python {env['python']} · {env['measured_at_utc']}")
    a, b, c = st.columns(3)
    a.metric("Request median", f"{r['pipeline_summary']['total_ns']['median_ns'] / 1e6:.3f} ms")
    b.metric("Request p95", f"{r['pipeline_summary']['total_ns']['p95_ns'] / 1e6:.3f} ms")
    c.metric("Envelope overhead", f"{r['message_overhead_bytes']} bytes")
    st.caption(r["methods"]["latency_scope"])
    for name in ("hash_latency.png", "pipeline_latency.png"):
        if (chosen.parent / name).exists():
            st.image(str(chosen.parent / name), width="stretch")
    with st.expander("Methods, environment and claim boundaries"):
        st.json({"methods": r["methods"], "environment": env, "claims": r["claims"]})
    for name in ("results.json", "hash_samples.csv", "pipeline_samples.csv", "scenarios.csv", "manifest.json"):
        path = chosen.parent / name
        if path.exists():
            st.download_button("Download " + name, path.read_bytes(), name, key=str(path))


def risk_tab():
    st.subheader("Threat inventory and migration rationale")
    st.caption("Hypothetical legacy CSMS inventory; no vendor firmware was audited. Severity ratings are qualitative.")
    report = riskanalysis.summary()
    st.dataframe(
        pd.DataFrame(
            [
                {
                    "Severity": i.severity,
                    "Area": i.area,
                    "Mechanism": i.weakness,
                    "Threat": i.threat,
                    "Replacement": i.replacement,
                }
                for i in report.sorted_items()
            ]
        ),
        hide_index=True,
        width="stretch",
    )
    st.markdown("**Attack feasibility by hash (best published cost of the capability each row needs)**")
    rows = riskanalysis.matrix(report)
    st.dataframe(
        pd.DataFrame(
            [
                {
                    "Area": r.area,
                    "Capability needed": r.capability,
                    **{h: r.cells[h][0] for h in riskanalysis.HASHES},
                    "Closed by": r.needs,
                }
                for r in rows
            ]
        ),
        hide_index=True,
        width="stretch",
    )
    sha3 = sum(r.fixed_by_hash_swap for r in rows)
    sha2 = sum(r.cells["SHA-256"][0] == riskanalysis.INFEASIBLE for r in rows)
    st.success(
        f"A swap to SHA3-256 closes {sha3} of {len(rows)} rows; SHA-256 closes {sha2}. The difference is length "
        "extension. Rows needing recomputation resistance need a key whatever the hash."
    )
    with st.expander("Published costs behind each cell"):
        st.dataframe(
            pd.DataFrame(
                [
                    {"Capability": cap, "Hash": h, "Feasibility": cost[0], "Best published cost": cost[1]}
                    for cap, cells in riskanalysis.CAPABILITY_COST.items()
                    for h, cost in cells.items()
                ]
            ),
            hide_index=True,
            width="stretch",
        )
    st.info(
        "SHA-256 and SHA3-256 remain unkeyed checksums. Message authenticity requires a MAC or signature. HMAC-SHA-256 is a secure comparison baseline; SHA-3 is selected to meet this project's migration target."
    )
    with st.expander("References"):
        for ref in report.references:
            st.write(ref)


def pilot_tab():
    st.subheader("The charging black box: recover the bill and its evidence")
    st.markdown(
        "The Pi records a request before forwarding it. A network outage leaves it pending. "
        "If the CSMS commits a bill but its reply disappears, a fresh authenticated retry recovers "
        "the response without billing again. Only a verified CSMS response reaches the charger."
    )
    st.code(
        "Charger → sealed custody journal → mutual TLS + SC2 → CSMS\n                    ↑                         ↓\n             retained request ← authenticated receipt",
        language="text",
    )
    st.info(
        "Disconnecting the backend never produces an invented success response. Charger offline authorization remains vendor behavior."
    )
    root = Path(__file__).resolve().parent / "artifacts"
    runs = sorted(root.glob("*/pilot-results.json"))
    if runs:
        chosen = st.selectbox("Pilot fault experiment", runs, index=len(runs) - 1, format_func=lambda p: p.parent.name)
        result = json.loads(chosen.read_text(encoding="utf-8"))
        a, b, c = st.columns(3)
        a.metric("Bills after lost reply + recovery", result["ledger_rows_after_recovery"])
        b.metric("Authenticated custody events", result["journal_events"])
        c.metric("Altered journal refused", "Yes" if result["tampered_custody_record_rejected_at_startup"] else "No")
        st.json(result)
        st.download_button("Download pilot fault evidence", chosen.read_bytes(), "pilot-results.json")
    else:
        st.code("python -m securecharge pilot-demo --out artifacts/pilot-run-01")
    st.caption(
        "A protected external anchor detects journal rollback. HMAC evidence assumes protected symmetric keys and is not third-party non-repudiation. Real Pi/charger and physical power-cut validation are separate measurements."
    )


def read_live(path: Path) -> dict:
    """Read the running backend's state without taking write locks."""
    connection = sqlite3.connect(f"file:{path.resolve().as_posix()}?mode=ro", uri=True, timeout=2)
    connection.row_factory = sqlite3.Row
    try:

        def rows(sql):
            return [dict(row) for row in connection.execute(sql)]

        return {
            "decisions": rows(
                "SELECT at, charge_point_id, accepted, legacy, reason, detail FROM audit_log"
                " WHERE layer = 'secure-csms' ORDER BY id DESC LIMIT 100"
            ),
            "counts": rows(
                "SELECT accepted, reason, COUNT(*) AS n FROM audit_log WHERE layer = 'secure-csms' GROUP BY accepted, reason"
            ),
            "bills": rows(
                "SELECT recorded_at, charge_point_id, transaction_id, energy_wh, amount_paise FROM ledger"
                " WHERE system = 'securecharge' ORDER BY id DESC LIMIT 50"
            ),
            "enrolled": rows("SELECT charge_point_id, enrolled_at FROM fleet_policy ORDER BY charge_point_id"),
        }
    finally:
        connection.close()


def _clock(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, timezone.utc).astimezone().strftime("%H:%M:%S")


@st.fragment(run_every=5)
def live_panel(path: Path):
    try:
        live = read_live(path)
    except sqlite3.Error as exc:
        st.warning(f"Backend database not readable yet ({exc}). Is securecharge-backend running?")
        return
    accepted = sum(row["n"] for row in live["counts"] if row["accepted"])
    rejected = sum(row["n"] for row in live["counts"] if not row["accepted"])
    billed = sum(row["amount_paise"] for row in live["bills"])
    a, b, c, d = st.columns(4)
    a.metric("Accepted messages", accepted)
    b.metric("Rejected messages", rejected)
    c.metric("Bills (latest 50)", len(live["bills"]))
    d.metric("Billed (latest 50)", format_inr(billed))
    left, right = st.columns([3, 2])
    with left:
        st.markdown("**Latest decisions**")
        if live["decisions"]:
            st.dataframe(
                pd.DataFrame(
                    {
                        "time": _clock(row["at"]),
                        "charger": row["charge_point_id"],
                        "result": "✅ accepted" if row["accepted"] else "⛔ " + row["reason"],
                        "signed": "no (legacy)" if row["legacy"] else "yes",
                        "detail": row["detail"],
                    }
                    for row in live["decisions"]
                ),
                hide_index=True,
                width="stretch",
            )
        else:
            st.caption("No messages yet. Run the self-test or the charger simulator on the Pi.")
    with right:
        st.markdown("**Rejections by reason**")
        reasons = {row["reason"]: row["n"] for row in live["counts"] if not row["accepted"]}
        if reasons:
            st.bar_chart(pd.Series(reasons, name="messages"), horizontal=True)
        else:
            st.caption("Nothing rejected yet.")
        st.markdown("**Enrolled chargers** (unsigned messages now refused)")
        st.dataframe(
            pd.DataFrame(
                {"charger": row["charge_point_id"], "since": _clock(row["enrolled_at"])} for row in live["enrolled"]
            ),
            hide_index=True,
            width="stretch",
        )
    if live["bills"]:
        st.markdown("**Bills**")
        st.dataframe(
            pd.DataFrame(
                {
                    "time": _clock(row["recorded_at"]),
                    "charger": row["charge_point_id"],
                    "transaction": row["transaction_id"],
                    "energy (kWh)": row["energy_wh"] / 1000,
                    "amount": format_inr(row["amount_paise"]),
                }
                for row in live["bills"]
            ),
            hide_index=True,
            width="stretch",
        )
    st.caption(f"Read-only view of {path} · refreshes every 5 seconds")


def live_tab():
    st.subheader("Live deployment: decisions made by the running backend")
    st.markdown(
        "This tab reads the database of the `securecharge-backend` service as it runs, for example on the "
        "Raspberry Pi. Run `sudo /opt/securecharge/deploy/pi/selftest.sh` or the charger simulator and watch "
        "the decisions arrive."
    )
    path = Path(os.environ.get("SECURECHARGE_LIVE_DB", "state/backend.sqlite"))
    if not path.is_file():
        st.info(
            f"No backend database at `{path}`. Install on the Pi with `sudo deploy/pi/install.sh`, or set "
            "SECURECHARGE_LIVE_DB to the backend's --database path."
        )
        return
    live_panel(path)


st.markdown(
    '<div class="eyebrow">OCPP 1.6 · SHA-3 MIGRATION · REPRODUCIBLE SECURITY EXPERIMENTS</div>', unsafe_allow_html=True
)
st.markdown('<h1 class="hero">SecureCharge Research Lab</h1>', unsafe_allow_html=True)
st.markdown(
    '<p class="subtitle">Retrofitting legacy charging integrity with an authenticated outer wrapper, durable migration policy, and evidence you can inspect.</p>',
    unsafe_allow_html=True,
)
st.sidebar.title("Experiment policy")
mode = st.sidebar.radio("Migration mode", list(Mode), index=2, format_func=lambda m: m.value)
algo = st.sidebar.selectbox("Legacy checksum", list(CHECKSUM_LABELS), format_func=lambda a: CHECKSUM_LABELS[a])
ttl = st.sidebar.slider("Signing lifetime (seconds)", 10, 600, 120, 10)
skew = st.sidebar.slider("Clock skew (seconds)", 0, 120, 30, 5)
st.sidebar.caption(
    "Signing freshness is separate from the original meter-event timestamp. Desktop evidence is never labeled as a Pi measurement."
)
lab = Lab(mode=mode, algorithm=algo, ttl_seconds=ttl, max_skew_seconds=skew)
tabs = st.tabs(
    [
        "Attack simulator",
        "Crypto core",
        "Targeted collision",
        "Collision substitution",
        "Migration fleet",
        "OCPP compatibility",
        "Research evidence",
        "Pi black box",
        "Live Pi",
        "Risk model",
    ]
)
with tabs[0]:
    attack_tab(lab)
with tabs[1]:
    crypto_tab()
with tabs[2]:
    targeted_tab()
with tabs[3]:
    collision_tab()
with tabs[4]:
    fleet_tab(mode)
with tabs[5]:
    protocol_tab()
with tabs[6]:
    evidence_tab()
with tabs[7]:
    pilot_tab()
with tabs[8]:
    live_tab()
with tabs[9]:
    risk_tab()
