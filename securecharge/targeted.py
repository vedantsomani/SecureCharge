"""Targeted MD5 substitution with chosen values, built from the published pair only.

MD5(A || S) == MD5(B || S) for the 128-byte Wang-Yu blocks A, B and ANY common
suffix S: their chaining values already agree after block 2 (see
``hashlab.collision_chaining_trace``). If a format reads a selector bit from
inside the 128-byte block and the value from the suffix, whoever prepares the
pair before its MD5 is pinned decides BOTH values. This is the published
"poisoned message" pattern (Daum & Lucks 2005; Gebhardt, Illies & Schindler
2005). No collision is computed here.

MVR-2 is a SYNTHETIC dual-register meter record, specified for this study:

    [0:128]    opaque vendor seal block; byte 19 bit 7 = active register bank
    [128:132]  b"MVR2"
    [132:136]  bank 0 reading, Wh, big-endian u32
    [136:140]  bank 1 reading, Wh, big-endian u32
    [140:160]  meter serial, ASCII, space padded

It travels base64-encoded in OCPP 1.6 ``sampledValue`` with ``format:
SignedData``. A pinned MD5 cannot tell the two records apart; a pinned
SHA3-256 can, and the SC2 MAC rejects the substituted message outright.
"""

from __future__ import annotations

import base64
import copy
import struct
from dataclasses import asdict, dataclass
from typing import Any

from . import security
from .collision import COLLISION_A, COLLISION_B
from .crypto import md5_hex, sha256_hex, sha3_256_hex
from .keys import Keyring
from .messages import MessageError, OcppCall, example_stop, price_for
from .serialization import canonical_json

MAGIC = b"MVR2"
RECORD_LENGTH = 160
SELECTOR_OFFSET, SELECTOR_BIT = 19, 7
MODEL = "MVR-2 synthetic dual-register record; no real vendor format is claimed"
HONEST_START_WH, HONEST_STOP_WH, SUBSTITUTED_STOP_WH = 48_000, 60_500, 48_100


def selector_bits(a: bytes = COLLISION_A, b: bytes = COLLISION_B) -> list[tuple[int, int, int, int]]:
    """Every (offset, bit, bit in A, bit in B) where the published blocks differ."""
    return [
        (offset, bit, (x >> bit) & 1, (y >> bit) & 1)
        for offset, (x, y) in enumerate(zip(a, b))
        for bit in range(8)
        if (x ^ y) >> bit & 1
    ]


def build_pair(honest_wh: int, substituted_wh: int, serial: str = "MTR-000417") -> tuple[bytes, bytes]:
    """Two MVR-2 records with one MD5: A selects bank 1 (honest), B bank 0 (substituted)."""
    for value in (honest_wh, substituted_wh):
        if type(value) is not int or not 0 <= value <= 0x7FFFFFFF:
            raise ValueError("readings must be 31-bit non-negative integers")
    suffix = MAGIC + struct.pack(">II", substituted_wh, honest_wh) + serial.encode("ascii").ljust(20, b" ")[:20]
    return COLLISION_A + suffix, COLLISION_B + suffix


def read_record(record: bytes) -> int:
    """Active-bank reading in Wh, as the modeled legacy firmware parses it."""
    if len(record) != RECORD_LENGTH or record[128:132] != MAGIC:
        raise MessageError("not an MVR-2 record")
    bank = (record[SELECTOR_OFFSET] >> SELECTOR_BIT) & 1
    return struct.unpack(">I", record[132 + 4 * bank : 136 + 4 * bank])[0]


def make_call(record: bytes, unique_id: str = "targeted-stop") -> OcppCall:
    """A schema-valid StopTransaction whose meterStop and SignedData agree."""
    call = example_stop(transaction_id=1, meter_stop=read_record(record), unique_id=unique_id)
    payload = copy.deepcopy(call.payload)
    payload["transactionData"] = [
        {
            "timestamp": payload["timestamp"],
            "sampledValue": [
                {
                    "value": base64.b64encode(record).decode("ascii"),
                    "format": "SignedData",
                    "measurand": "Energy.Active.Import.Register",
                    "unit": "Wh",
                }
            ],
        }
    ]
    return call.with_payload(payload).validate()


def _record_of(call: OcppCall) -> bytes:
    sample = call.payload["transactionData"][0]["sampledValue"][0]
    if sample["format"] != "SignedData":
        raise MessageError("expected SignedData")
    return base64.b64decode(sample["value"], validate=True)


def pinned_check_accepts(call: OcppCall, pinned: str, digest=md5_hex) -> bool:
    """Legacy rule: decoded record matches a PINNED digest and agrees with meterStop."""
    try:
        call.validate()
        record = _record_of(call)
        return digest(record) == pinned and read_record(record) == call.payload["meterStop"]
    except (KeyError, ValueError, TypeError, IndexError):
        return False


@dataclass(frozen=True)
class TargetedExperiment:
    model: str
    selector: str
    candidate_selector_bits: int
    record_bytes: int
    pinned_md5: str
    meter_start_wh: int
    honest_stop_wh: int
    substituted_stop_wh: int
    honest_bill_paise: int
    substituted_bill_paise: int
    md5_records_equal: bool
    sha1_records_equal: bool
    sha256_records_equal: bool
    sha3_records_equal: bool
    md5_pinned_accepts_both: bool
    sha3_pinned_accepts_substitution: bool
    sc2_substitution_reason: str
    full_json_md5_equal: bool


def run(
    honest_stop_wh: int = HONEST_STOP_WH,
    substituted_stop_wh: int = SUBSTITUTED_STOP_WH,
    meter_start_wh: int = HONEST_START_WH,
) -> TargetedExperiment:
    import hashlib

    honest_record, substituted_record = build_pair(honest_stop_wh, substituted_stop_wh)
    honest, substituted = make_call(honest_record), make_call(substituted_record)
    pinned_md5, pinned_sha3 = md5_hex(honest_record), sha3_256_hex(honest_record)
    keyring = Keyring({"fixture": bytes(range(32))}, "fixture")
    envelope = security.attach(honest, keyring, ts=1_790_000_900, nonce="b" * 32)
    try:
        security.verify(envelope.with_payload(substituted.payload), keyring)
        reason = "ACCEPTED"
    except security.BadTag:
        reason = "BAD_TAG"
    sha1 = lambda d: hashlib.sha1(d, usedforsecurity=False).hexdigest()  # noqa: E731
    return TargetedExperiment(
        model=MODEL,
        selector=f"byte {SELECTOR_OFFSET} bit {SELECTOR_BIT} of the 128-byte seal block",
        candidate_selector_bits=len(selector_bits()),
        record_bytes=len(honest_record),
        pinned_md5=pinned_md5,
        meter_start_wh=meter_start_wh,
        honest_stop_wh=honest_stop_wh,
        substituted_stop_wh=substituted_stop_wh,
        honest_bill_paise=price_for(honest_stop_wh - meter_start_wh),
        substituted_bill_paise=price_for(substituted_stop_wh - meter_start_wh),
        md5_records_equal=md5_hex(honest_record) == md5_hex(substituted_record),
        sha1_records_equal=sha1(honest_record) == sha1(substituted_record),
        sha256_records_equal=sha256_hex(honest_record) == sha256_hex(substituted_record),
        sha3_records_equal=sha3_256_hex(honest_record) == sha3_256_hex(substituted_record),
        md5_pinned_accepts_both=pinned_check_accepts(honest, pinned_md5)
        and pinned_check_accepts(substituted, pinned_md5),
        sha3_pinned_accepts_substitution=pinned_check_accepts(substituted, pinned_sha3, sha3_256_hex),
        sc2_substitution_reason=reason,
        full_json_md5_equal=md5_hex(canonical_json(honest.to_frame()))
        == md5_hex(canonical_json(substituted.to_frame())),
    )


def report() -> dict[str, Any]:
    return asdict(run())
