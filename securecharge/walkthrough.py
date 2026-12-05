"""Text reports for the crypto-core, targeted-collision and compatibility evidence.

Each ``*_text`` function returns what the matching CLI command prints, and
``ps_check`` re-derives every problem-statement claim and reports PASS/FAIL.
"""

from __future__ import annotations

from dataclasses import dataclass

from .messages import format_inr

RULE = "=" * 92


def hash_lab_text() -> str:
    from . import hashlab
    from .collision import COLLISION_A, COLLISION_B

    lines = [RULE, "HASH LAB - MD5, SHA-1, SHA-256 and SHA-3/Keccak written from the standards", RULE]
    agreement = hashlab.agreement_with_hashlib()
    lines.append("Reference implementation equals hashlib on 76 inputs across block boundaries:")
    lines += [f"  {name:<9} {'PASS' if ok else 'FAIL'}" for name, ok in agreement.items()]
    lines += ["", f"  {'Hash':<9} {'Construction':<24} {'Digest':>6} {'Block/rate':>10} {'Hidden':>7}  Length ext."]
    for p in hashlab.profiles():
        lines.append(
            f"  {p.algorithm:<9} {p.construction:<24} {p.digest_bits:>6} {p.block_or_rate_bits:>10} "
            f"{p.hidden_state_bits:>7}  {'yes' if p.length_extension else 'no'}"
        )
    lines += ["", "Published MD5 pair inside the compression function (chaining value after each block):"]
    for block, a, b in hashlab.collision_chaining_trace(COLLISION_A, COLLISION_B):
        lines.append(f"  block {block}: A {a}\n           B {b}  {'EQUAL' if a == b else 'differ'}")
    lines.append("  Equal chaining values stay equal under any common suffix: the basis of the targeted attack.")
    lines += ["", "Avalanche (one flipped input bit, 200 trials): mean fraction of output bits changed"]
    for name in ("md5", "sha1", "sha256", "sha3_256"):
        mean, stdev = hashlab.avalanche(name)
        lines.append(f"  {hashlab.LABELS[name]:<9} {mean:.4f} +/- {stdev:.4f}")
    lines.append("  Diffusion is ideal for all four; MD5's weakness is structural, not statistical.")
    keccak = hashlab.KECCAK_256.digest(b"").hex()
    lines += ["", f"Keccak-256('') = {keccak[:24]}... differs from SHA3-256('') (padding suffix 0x01 vs 0x06)."]
    return "\n".join(lines)


def length_extension_text() -> str:
    from . import length_extension as le

    lines = [RULE, "LENGTH EXTENSION - tag = H(secret || body) on a tariff push (synthetic LCFG-1)", RULE]
    lines.append(
        f"{'Hash':<9} {'State revealed':>14} {'Hidden':>7}  {'Keyless tag accepted':<21} {'Tariff becomes':<15} HMAC"
    )
    for r in le.report():
        lines.append(
            f"{r.algorithm:<9} {r.revealed_state_bits:>14} {r.hidden_state_bits:>7}  "
            f"{'YES' if r.forged_tag_verifies else 'no':<21} {r.tariff_if_accepted or '-':<15} "
            f"{'forged' if r.hmac_forged_tag_verifies else 'holds'}"
        )
    lines += [
        "",
        "MD5, SHA-1 and SHA-256 output their whole final chaining value, so the tag can be resumed.",
        "SHA3-256 outputs 256 of 1600 sponge bits; the 512-bit capacity stays hidden. HMAC holds for all.",
        "A strict JSON parser rejects the glue bytes; a lenient key=value parser does not.",
    ]
    return "\n".join(lines)


def targeted_text() -> str:
    from . import targeted

    r = targeted.run()
    yes = {True: "EQUAL", False: "differ"}
    return "\n".join(
        [
            RULE,
            "TARGETED MD5 SUBSTITUTION - chosen readings, published Wang-Yu blocks + common suffix",
            RULE,
            f"Model: {r.model}",
            f"Selector: {r.selector} ({r.candidate_selector_bits} usable differing bits)",
            f"Record: {r.record_bytes} bytes, pinned MD5 {r.pinned_md5}",
            "",
            f"  Honest record      meterStop {r.honest_stop_wh:>6} Wh -> {format_inr(r.honest_bill_paise)}",
            f"  Substituted record meterStop {r.substituted_stop_wh:>6} Wh -> {format_inr(r.substituted_bill_paise)}",
            "",
            f"  MD5 {yes[r.md5_records_equal]}  SHA-1 {yes[r.sha1_records_equal]}  "
            f"SHA-256 {yes[r.sha256_records_equal]}  SHA3-256 {yes[r.sha3_records_equal]}",
            f"  Legacy pinned-MD5 check accepts both:      {r.md5_pinned_accepts_both}",
            f"  Pinned SHA3-256 accepts the substitution:  {r.sha3_pinned_accepts_substitution}",
            f"  SC2 (HMAC-SHA3-256) on the substitution:   {r.sc2_substitution_reason}",
            f"  Full OCPP JSON MD5 equal:                  {r.full_json_md5_equal} (collision is in the decoded record)",
            "",
            "No collision is computed: the published blocks are extended with a common suffix.",
        ]
    )


def firmware_text() -> str:
    from . import firmware

    r = firmware.run()
    return "\n".join(
        [
            RULE,
            "FIRMWARE MANIFEST - one MD5, two calibration gains (synthetic inert FWC-1 images)",
            RULE,
            f"Image: {r.image_bytes} bytes, manifest MD5 {r.manifest_md5}; MD5 equal {r.md5_equal}, "
            f"SHA3-256 equal {r.sha3_equal}",
            f"  Honest image      gain {r.honest_gain_ppm:>9} ppm: 12.5 kWh reported as {r.honest_reported_wh} Wh "
            f"-> {format_inr(r.honest_bill_paise)}",
            f"  Substituted image gain {r.substituted_gain_ppm:>9} ppm: 12.5 kWh reported as "
            f"{r.substituted_reported_wh} Wh -> {format_inr(r.substituted_bill_paise)}",
            f"  Legacy MD5 bootloader installs: honest {r.legacy_installs_honest}, "
            f"substituted {r.legacy_installs_substituted}",
            f"  Ed25519-signed SHA3-256 manifest: honest {r.secure_honest}, substituted {r.secure_substituted}, "
            f"re-install of same version {r.secure_replayed_old_version}",
        ]
    )


def compat_text(interop_run: bool = False) -> str:
    from . import inband

    lines = [RULE, "BACKWARD COMPATIBILITY - SC2-DT tags in standard OCPP 1.6 DataTransfer", RULE]
    lines.append(f"{'Charger':<31} {'CSMS':<31} {'Scenario':<30} {'DataTransfer':<15} {'Result':<28} Bill")
    for c in inband.compatibility_matrix():
        auth = " +auth" if c.authenticated else ""
        lines.append(
            f"{c.charger:<31} {c.csms:<31} {c.scenario:<30} {c.carrier_status:<15} {c.outcome + auth:<28} {c.bill}"
        )
    sizes = inband.overhead_bytes()
    lines += [
        "",
        f"StopTransaction wire bytes: plain {sizes['plain_call']}; outer SC2 envelope {sizes['sc2_envelope']} "
        f"(+{sizes['sc2_envelope_overhead']}); SC2-DT adds a {sizes['sc2_dt_carrier']}-byte DataTransfer "
        f"and {sizes['sc2_dt_extra_round_trips']} round trip.",
    ]
    if interop_run:
        from . import interop

        result = interop.run()
        lines += ["", "Independent OCPP 1.6 library (Mobility House `ocpp`, strict schemas), real WebSocket ocpp1.6:"]
        for name in ("stock_library_default", "stock_spec_vendor_policy", "securecharge_upgraded_enforce"):
            for e in result[name]["exchanges"]:
                carrier = e["carrier_reply"]
                status = carrier[2] if carrier[0] == 4 else carrier[2]["status"]
                outcome = "CALLRESULT" if e["call_reply"][0] == 3 else "CALLERROR"
                lines.append(f"  {name:<30} {e['action']:<17} tag reply {status:<16} business CALL {outcome}")
    return "\n".join(lines)


@dataclass(frozen=True)
class Check:
    requirement: str
    claim: str
    passed: bool
    evidence: str


def ps_check(include_network: bool = True) -> list[Check]:
    """Re-run the experiments behind each problem-statement line and check the claims."""
    from . import collision, firmware, hashlab, inband, length_extension, riskanalysis, targeted

    agreement = hashlab.agreement_with_hashlib(samples=16)
    pair = collision.analyse()
    ext = {r.algorithm: r for r in length_extension.report()}
    tgt, fw = targeted.run(), firmware.run()
    matrix = riskanalysis.matrix()
    compat = {(c.charger, c.csms, c.scenario): c for c in inband.compatibility_matrix()}
    honest = "honest 12.5 kWh session"
    checks = [
        Check(
            "Core crypto",
            "MD5, SHA-1, SHA-256, SHA3-256 implemented from the standards match hashlib",
            all(agreement.values()),
            ", ".join(f"{k} {'ok' if v else 'FAIL'}" for k, v in agreement.items()),
        ),
        Check(
            "Core crypto",
            "Published pair collides in MD5 only",
            pair.md5_collides and not any(pair.same(h) for h in ("SHA-1", "SHA-256", "SHA3-256")),
            f"MD5 {pair.digests['MD5'][0]}",
        ),
        Check(
            "Core crypto",
            "Secret-prefix MAC extends for MD5/SHA-1/SHA-256, not SHA3-256",
            all(ext[h].forged_tag_verifies for h in ("MD5", "SHA-1", "SHA-256"))
            and not ext["SHA3-256"].forged_tag_verifies,
            "tariff 1200 -> 1 paise/kWh with a keyless tag; SHA3 capacity 512 bits hidden",
        ),
        Check(
            "Targeted collision (OCPP 1.6)",
            "Chosen readings under one pinned MD5 in schema-valid SignedData",
            tgt.md5_pinned_accepts_both and tgt.substituted_bill_paise == 120,
            f"{format_inr(tgt.honest_bill_paise)} vs {format_inr(tgt.substituted_bill_paise)}",
        ),
        Check(
            "Targeted collision (firmware)",
            "Legacy MD5 manifest installs a twin image with a different calibration",
            fw.legacy_installs_substituted and fw.substituted_reported_wh == 100,
            f"12.5 kWh reported as {fw.substituted_reported_wh} Wh",
        ),
        Check(
            "SHA-3 upgrade",
            "SHA3-256 pinning, SC2 MAC and signed manifest reject the substitutions",
            not tgt.sha3_pinned_accepts_substitution
            and tgt.sc2_substitution_reason == "BAD_TAG"
            and fw.secure_substituted == "DIGEST_MISMATCH",
            f"SC2 {tgt.sc2_substitution_reason}; bootloader {fw.secure_substituted}",
        ),
        Check(
            "Collision risk analysis",
            "SHA3-256 closes more inventory rows than SHA-256; recomputation rows need a key",
            sum(r.fixed_by_hash_swap for r in matrix)
            > sum(r.cells["SHA-256"][0] == riskanalysis.INFEASIBLE for r in matrix)
            and not any(r.fixed_by_hash_swap for r in matrix if r.capability == "recompute"),
            f"{sum(r.fixed_by_hash_swap for r in matrix)} of {len(matrix)} rows closed by SHA3-256 alone",
        ),
        Check(
            "Backward compatible",
            "Unmodified OCPP 1.6 CSMS still bills SC2-DT traffic correctly",
            compat[("Charger + SC2-DT gateway", "Unmodified OCPP 1.6 CSMS", honest)].bill == "₹150.00",
            "DataTransfer answered UnknownVendorId; CALL unchanged",
        ),
        Check(
            "Backward compatible",
            "Upgraded CSMS authenticates SC2-DT and still serves legacy chargers in migration mode",
            compat[("Charger + SC2-DT gateway", "Upgraded CSMS, migration mode", honest)].authenticated
            and compat[("Legacy charger (no gateway)", "Upgraded CSMS, migration mode", honest)].bill == "₹150.00",
            "durable enrollment then blocks unsigned fallback",
        ),
        Check(
            "Backward compatible",
            "Edited, stripped and replayed SC2-DT traffic is rejected",
            "BAD_TAG"
            in compat[
                ("Charger + SC2-DT gateway", "Upgraded CSMS, migration mode", "meterStop edited in transit")
            ].outcome
            and "MISSING_SECURITY"
            in compat[
                ("Enrolled charger, tag stripped", "Upgraded CSMS, migration mode", "downgrade to unsigned")
            ].outcome
            and "REPLAY"
            in compat[
                ("Charger + SC2-DT gateway", "Upgraded CSMS, migration mode", "recorded tag + CALL replayed")
            ].outcome,
            "BAD_TAG / MISSING_SECURITY / REPLAY",
        ),
    ]
    if include_network:
        from . import interop

        result = interop.run()
        ok = all(
            [e["call_reply"][0] for e in result[name]["exchanges"]] == [3, 3]
            for name in ("stock_library_default", "stock_spec_vendor_policy")
        )
        checks.append(
            Check(
                "Backward compatible",
                "An independent OCPP 1.6 library accepts every protected CALL over a real WebSocket",
                ok and result["securecharge_upgraded_enforce"]["enrolled"],
                "Mobility House `ocpp` strict schema validation, subprotocol ocpp1.6",
            )
        )
    return checks


def ps_check_text(include_network: bool = True) -> tuple[str, bool]:
    checks = ps_check(include_network)
    lines = [RULE, "PROBLEM STATEMENT #18 - every claim re-derived now", RULE]
    for c in checks:
        lines.append(f"[{'PASS' if c.passed else 'FAIL'}] {c.requirement:<29} {c.claim}")
        lines.append(f"       {'':<29} evidence: {c.evidence}")
    passed = sum(c.passed for c in checks)
    lines += ["", f"{passed}/{len(checks)} claims hold."]
    return "\n".join(lines), passed == len(checks)
