"""SC2-DT: the SC2 tag carried in-band, as a standard OCPP 1.6 DataTransfer.

OCPP 1.6 defines DataTransfer for vendor extensions and requires a CSMS that
does not recognise ``vendorId`` to answer ``status: UnknownVendorId``. A
charger-side gateway therefore sends, per protected CALL::

    [2, "<id>", "DataTransfer", {"vendorId": "org.securecharge", "messageId": "SC2Tag",
                                 "data": "<SC-JSON-1 {for, v, kid, ts, nonce, cp, tag}>"}]
    [2, "<uid>", "<Action>", {<unchanged payload>}]

Both frames are schema-valid OCPP 1.6, so an UNMODIFIED CSMS keeps working
(it declines the DataTransfer and processes the CALL). An upgraded CSMS pairs
the tag with the CALL named in ``for`` and runs exactly the SC2 check
(``security.verify``: same key, same MAC input) plus the durable enrollment,
replay and atomic-billing rules of ``SecureCsms``. The cost is one extra
request/response per protected CALL. The outer-envelope mode remains the
lower-latency option when both link ends can be changed.

The DataTransfer reply means "tag received", never "verified": the MAC can only
be checked once the CALL it covers arrives.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
from typing import Any

from . import billing, security
from .backend import Mode, SecureCsms
from .clock import Clock, FakeClock, SystemClock
from .keys import Keyring
from .messages import UNIQUE_ID_RE, MessageError, OcppCall, example_start, example_stop, format_inr, new_unique_id
from .protocol import response_for
from .serialization import CanonicalizationError, canonical_json, parse_json
from .storage import Store
from .transport import Envelope
from .verdict import Layer, Verdict

VENDOR_ID = "org.securecharge"
MESSAGE_ID = "SC2Tag"
MAX_PENDING_TAGS = 32


def seal(
    call: OcppCall, keyring: Keyring, *, ts: int, charge_point_id: str, nonce: str | None = None
) -> tuple[OcppCall, OcppCall]:
    """(DataTransfer carrying the SC2 tag, the unchanged CALL). Send in that order."""
    sc = security.attach(call.validate(), keyring, ts=ts, nonce=nonce, charge_point_id=charge_point_id).security
    data = canonical_json({"for": call.unique_id, **sc}).decode("ascii")
    carrier = OcppCall(
        new_unique_id(), "DataTransfer", {"vendorId": VENDOR_ID, "messageId": MESSAGE_ID, "data": data}
    ).validate()
    return carrier, call


def _call_error(frame: Any, code: str, detail: str) -> list[Any]:
    uid = frame[1] if isinstance(frame, list) and len(frame) > 1 and isinstance(frame[1], str) else ""
    return [4, uid, code, detail[:200], {}]


def _parse(frame: Any) -> OcppCall:
    if isinstance(frame, (str, bytes)):
        frame = parse_json(frame)
    return OcppCall.from_frame(frame)


class PlainOcppCsms:
    """An UNMODIFIED OCPP 1.6 CSMS: strict schema parser, bills, knows no vendor extensions."""

    def __init__(self, store: Store, clock: Clock | None = None) -> None:
        self.store, self.clock = store, clock or SystemClock()
        self.last_verdict: Verdict | None = None

    def handle(self, frame: Any, charge_point_id: str) -> list[Any]:
        try:
            call = _parse(frame).validate()
        except (MessageError, CanonicalizationError) as exc:
            return _call_error(frame, "FormationViolation", str(exc))
        reason, detail, facts = billing.apply(self.store, "legacy", call, charge_point_id, self.clock.now())
        self.last_verdict = Verdict(Layer.LEGACY, reason, detail, facts, legacy=True)
        return response_for(call, self.last_verdict)


class InbandCsms:
    """Upgraded CSMS front end that speaks only OCPP 1.6: pairs SC2Tag DataTransfers with CALLs."""

    def __init__(self, backend: SecureCsms, max_pending: int = MAX_PENDING_TAGS) -> None:
        self.backend, self.max_pending = backend, max_pending
        self._pending: OrderedDict[tuple[str, str], dict[str, Any]] = OrderedDict()
        self.last_verdict: Verdict | None = None

    def handle(self, frame: Any, charge_point_id: str) -> list[Any]:
        try:
            call = _parse(frame)
        except (MessageError, CanonicalizationError) as exc:
            return _call_error(frame, "FormationViolation", str(exc))
        if call.action == "DataTransfer":
            return self._carrier(call, charge_point_id)
        sc = self._pending.pop((charge_point_id, call.unique_id), None)
        envelope = Envelope(call, None, sc, sc is not None)
        self.last_verdict = self.backend.receive(envelope.to_frame(), charge_point_id)
        return response_for(call, self.last_verdict)

    def _carrier(self, call: OcppCall, cp: str) -> list[Any]:
        try:
            call.validate()
        except MessageError as exc:
            return _call_error(call.to_frame(), "FormationViolation", str(exc))
        payload = call.payload
        if payload["vendorId"] != VENDOR_ID:
            return [3, call.unique_id, {"status": "UnknownVendorId"}]
        if payload.get("messageId") != MESSAGE_ID:
            return [3, call.unique_id, {"status": "UnknownMessageId"}]
        try:
            data = parse_json(payload.get("data", ""))
            if not isinstance(data, dict):
                raise MessageError("tag data must be an object")
            target = data.pop("for", None)
            if not isinstance(target, str) or not UNIQUE_ID_RE.fullmatch(target):
                raise MessageError("tag must name the CALL it protects")
            sc = security.well_formed(data)
        except (MessageError, CanonicalizationError, security.ExtensionError):
            return [3, call.unique_id, {"status": "Rejected"}]
        if sc["cp"] != cp:
            return [3, call.unique_id, {"status": "Rejected"}]
        self._pending[(cp, target)] = sc
        self._pending.move_to_end((cp, target))
        while len(self._pending) > self.max_pending:
            self._pending.popitem(last=False)
        return [3, call.unique_id, {"status": "Accepted"}]


# ---------------------------------------------------------------- compatibility matrix

CP = "CP-01"
SIGN_AT = 1_790_000_900


@dataclass(frozen=True)
class CompatCase:
    charger: str
    csms: str
    scenario: str
    carrier_status: str  # reply to the DataTransfer, or "-" when none was sent
    outcome: str  # verdict of the closing StopTransaction
    authenticated: bool
    bill: str
    frames_per_call: int


def _endpoint(kind: str, keyring: Keyring, clock: Clock):
    store = Store()
    if kind == "plain":
        return PlainOcppCsms(store, clock)
    mode = Mode.MONITOR if kind == "monitor" else Mode.ENFORCE
    return InbandCsms(SecureCsms(keyring, store, clock, mode=mode, legacy_algorithm=None))


def _send(endpoint, call: OcppCall, keyring: Keyring, *, sealed: bool, edit_meter_stop: int | None = None):
    """Deliver one CALL; returns (carrier status, CALL response)."""
    status = "-"
    if sealed:
        carrier, call = seal(call, keyring, ts=SIGN_AT, charge_point_id=CP)
        status = endpoint.handle(carrier.to_frame(), CP)[2].get("status", "?")
    if edit_meter_stop is not None:
        call = call.with_payload({**call.payload, "meterStop": edit_meter_stop})
    return status, endpoint.handle(call.to_frame(), CP)


def _session(endpoint, keyring: Keyring, *, sealed: bool, start_wh=48_000, stop_wh=60_500, edit_meter_stop=None):
    tag = new_unique_id()[:8]
    _, started = _send(endpoint, example_start(start_wh, unique_id=f"{tag}-start"), keyring, sealed=sealed)
    if started[0] != 3:
        return "-", started, endpoint.last_verdict
    stop = example_stop(started[2]["transactionId"], stop_wh, unique_id=f"{tag}-stop")
    status, stopped = _send(endpoint, stop, keyring, sealed=sealed, edit_meter_stop=edit_meter_stop)
    return status, stopped, endpoint.last_verdict


def _case(charger, csms, scenario, status, verdict, sealed) -> CompatCase:
    facts = verdict.facts or {}
    bill = format_inr(facts["amount_paise"]) if "amount_paise" in facts else "no bill"
    return CompatCase(
        charger,
        csms,
        scenario,
        status,
        verdict.label,
        verdict.layer is Layer.BACKEND and not verdict.legacy and verdict.accepted,
        bill,
        2 if sealed else 1,
    )


def compatibility_matrix() -> list[CompatCase]:
    """Every charger/CSMS pairing, plus the attacks an upgraded CSMS must stop."""
    keyring = Keyring({"gw-1": bytes(range(32))}, "gw-1", {"gw-1": CP})
    labels = {
        "plain": "Unmodified OCPP 1.6 CSMS",
        "monitor": "Upgraded CSMS, migration mode",
        "enforce": "Upgraded CSMS, enforce mode",
    }
    chargers = {False: "Legacy charger (no gateway)", True: "Charger + SC2-DT gateway"}
    cases = []
    for kind, csms in labels.items():
        for sealed, charger in chargers.items():
            endpoint = _endpoint(kind, keyring, FakeClock(SIGN_AT))
            status, _, verdict = _session(endpoint, keyring, sealed=sealed)
            cases.append(_case(charger, csms, "honest 12.5 kWh session", status, verdict, sealed))

    plain = _endpoint("plain", keyring, FakeClock(SIGN_AT))
    status, _, verdict = _session(plain, keyring, sealed=True, edit_meter_stop=48_100)
    cases.append(_case(chargers[True], labels["plain"], "meterStop edited in transit", status, verdict, True))

    monitor = _endpoint("monitor", keyring, FakeClock(SIGN_AT))
    _session(monitor, keyring, sealed=True)  # enrolls CP-01
    status, _, verdict = _session(monitor, keyring, sealed=True, edit_meter_stop=48_100)
    cases.append(_case(chargers[True], labels["monitor"], "meterStop edited in transit", status, verdict, True))
    _, _, verdict = _session(monitor, keyring, sealed=False)
    cases.append(
        _case("Enrolled charger, tag stripped", labels["monitor"], "downgrade to unsigned", "-", verdict, False)
    )

    replay = _endpoint("monitor", keyring, FakeClock(SIGN_AT))
    start = example_start(unique_id="r-start")
    carrier, call = seal(start, keyring, ts=SIGN_AT, charge_point_id=CP)
    for frame in (carrier, call):
        replay.handle(frame.to_frame(), CP)
    status = replay.handle(carrier.to_frame(), CP)[2]["status"]
    replay.handle(call.to_frame(), CP)
    cases.append(
        _case(chargers[True], labels["monitor"], "recorded tag + CALL replayed", status, replay.last_verdict, True)
    )
    return cases


def overhead_bytes() -> dict[str, int]:
    """Wire bytes for one StopTransaction: plain, outer SC2 envelope, and SC2-DT."""
    keyring = Keyring({"gw-1": bytes(range(32))}, "gw-1", {"gw-1": CP})
    call = example_stop()
    plain = len(canonical_json(call.to_frame()))
    envelope = len(security.attach(call, keyring, ts=SIGN_AT, nonce="c" * 32, charge_point_id=CP).to_bytes())
    carrier, _ = seal(call, keyring, ts=SIGN_AT, charge_point_id=CP, nonce="c" * 32)
    return {
        "plain_call": plain,
        "sc2_envelope": envelope,
        "sc2_envelope_overhead": envelope - plain,
        "sc2_dt_carrier": len(canonical_json(carrier.to_frame())),
        "sc2_dt_extra_round_trips": 1,
    }
