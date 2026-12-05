"""SC2-DT: in-band DataTransfer tags keep unmodified OCPP 1.6 CSMSs working."""

import json

from securecharge import inband, interop
from securecharge.backend import Mode, SecureCsms
from securecharge.clock import FakeClock
from securecharge.keys import Keyring
from securecharge.messages import OcppCall, example_start, example_stop
from securecharge.protocol import validate_payload
from securecharge.storage import Store

KEYS = Keyring({"gw-1": bytes(range(32))}, "gw-1", {"gw-1": "CP-01"})


def _upgraded(mode=Mode.MONITOR, max_pending=inband.MAX_PENDING_TAGS):
    backend = SecureCsms(KEYS, Store(), FakeClock(inband.SIGN_AT), mode=mode, legacy_algorithm=None)
    return inband.InbandCsms(backend, max_pending=max_pending)


def test_both_frames_are_schema_valid_ocpp_and_call_is_unchanged():
    call = example_stop()
    carrier, sent = inband.seal(call, KEYS, ts=inband.SIGN_AT, charge_point_id="CP-01")
    assert sent.to_frame() == call.to_frame()
    validate_payload("DataTransfer", carrier.payload)
    validate_payload("StopTransaction", sent.payload)
    assert json.loads(carrier.payload["data"])["for"] == call.unique_id


def test_compatibility_matrix_outcomes():
    rows = {(c.charger, c.csms, c.scenario): c for c in inband.compatibility_matrix()}
    honest = "honest 12.5 kWh session"
    for csms in ("Unmodified OCPP 1.6 CSMS", "Upgraded CSMS, migration mode"):
        for charger in ("Legacy charger (no gateway)", "Charger + SC2-DT gateway"):
            assert rows[(charger, csms, honest)].bill == "₹150.00"
    assert rows[("Charger + SC2-DT gateway", "Unmodified OCPP 1.6 CSMS", honest)].carrier_status == "UnknownVendorId"
    assert rows[("Charger + SC2-DT gateway", "Upgraded CSMS, migration mode", honest)].authenticated
    assert rows[("Charger + SC2-DT gateway", "Upgraded CSMS, enforce mode", honest)].authenticated
    assert "MISSING_SECURITY" in rows[("Legacy charger (no gateway)", "Upgraded CSMS, enforce mode", honest)].outcome
    edited = "meterStop edited in transit"
    assert rows[("Charger + SC2-DT gateway", "Unmodified OCPP 1.6 CSMS", edited)].bill == "₹1.20"
    assert "BAD_TAG" in rows[("Charger + SC2-DT gateway", "Upgraded CSMS, migration mode", edited)].outcome
    stripped = rows[("Enrolled charger, tag stripped", "Upgraded CSMS, migration mode", "downgrade to unsigned")]
    assert "MISSING_SECURITY" in stripped.outcome
    replayed = rows[("Charger + SC2-DT gateway", "Upgraded CSMS, migration mode", "recorded tag + CALL replayed")]
    assert "REPLAY" in replayed.outcome


def test_carrier_replies_follow_the_dataTransfer_rules():
    csms = _upgraded()

    def dt(payload):
        return csms.handle([2, "dt-1", "DataTransfer", payload], "CP-01")[2]

    assert dt({"vendorId": "com.other"}) == {"status": "UnknownVendorId"}
    assert dt({"vendorId": inband.VENDOR_ID, "messageId": "Other"}) == {"status": "UnknownMessageId"}
    assert dt({"vendorId": inband.VENDOR_ID, "messageId": inband.MESSAGE_ID, "data": "not json"}) == {
        "status": "Rejected"
    }
    carrier, _ = inband.seal(example_start(), KEYS, ts=inband.SIGN_AT, charge_point_id="CP-01")
    assert csms.handle(carrier.to_frame(), "CP-02")[2] == {"status": "Rejected"}  # tag names another charger
    reply = csms.handle([2, "bad", "DataTransfer", {"vendorId": 5}], "CP-01")
    assert reply[0] == 4 and reply[2] == "FormationViolation"


def test_tag_only_protects_the_call_it_names():
    csms = _upgraded(Mode.ENFORCE)
    carrier, _ = inband.seal(example_start(unique_id="named"), KEYS, ts=inband.SIGN_AT, charge_point_id="CP-01")
    csms.handle(carrier.to_frame(), "CP-01")
    other = example_start(unique_id="different")
    reply = csms.handle(other.to_frame(), "CP-01")
    assert reply[0] == 4 and csms.last_verdict.reason.value == "MISSING_SECURITY"


def test_pending_tags_are_bounded():
    csms = _upgraded(max_pending=2)
    for i in range(5):
        call = OcppCall(f"c{i}", "Heartbeat", {})
        carrier, _ = inband.seal(call, KEYS, ts=inband.SIGN_AT, charge_point_id="CP-01")
        csms.handle(carrier.to_frame(), "CP-01")
    assert len(csms._pending) == 2 and ("CP-01", "c4") in csms._pending


def test_overhead_accounting():
    sizes = inband.overhead_bytes()
    assert sizes["sc2_envelope_overhead"] == sizes["sc2_envelope"] - sizes["plain_call"] > 0
    assert sizes["sc2_dt_carrier"] > 0 and sizes["sc2_dt_extra_round_trips"] == 1


def test_independent_ocpp_library_accepts_protected_calls_over_websockets():
    result = interop.run()
    for variant in ("stock_library_default", "stock_spec_vendor_policy"):
        run = result[variant]
        assert [e["call_reply"][0] for e in run["exchanges"]] == [3, 3]
        business = [c for c in run["business_calls_received"] if c[0] != "DataTransfer"]
        assert business == [("StartTransaction", 48_000), ("StopTransaction", 60_500)]
    assert [e["carrier_reply"][0] for e in result["stock_library_default"]["exchanges"]] == [4, 4]
    assert all(
        e["carrier_reply"][2] == {"status": "UnknownVendorId"} for e in result["stock_spec_vendor_policy"]["exchanges"]
    )
    upgraded = result["securecharge_upgraded_enforce"]
    assert upgraded["enrolled"] and [row["amount_paise"] for row in upgraded["ledger"]] == [15_000]
