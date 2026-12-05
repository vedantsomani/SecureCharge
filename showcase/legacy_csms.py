"""The vulnerable 'before' system: a legacy OCPP 1.6 CSMS as many retrofits find it.

    python -m showcase.legacy_csms --port 9100 --database state/showcase-legacy.sqlite

* plain ws:// (OCPP 1.6 security profile 0): no TLS, any client may claim any charger ID;
* integrity = the modeled vendor MD5 checksum (securecharge.legacy), which anyone can recompute;
* sealed meter records (MVR-2 SignedData) are checked against a PINNED MD5 seal, the rule of
  securecharge.targeted. Naive edits fail that check; an MD5 collision passes it.

This is a lab model of legacy behaviour, never a production service.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import time

from websockets.asyncio.server import serve

from securecharge.crypto import md5_hex
from securecharge.deployment import charger_from_path
from securecharge.legacy import LegacyCsms
from securecharge.messages import MessageError, format_inr
from securecharge.protocol import response_for
from securecharge.storage import Store
from securecharge.targeted import HONEST_STOP_WH, SUBSTITUTED_STOP_WH, build_pair, pinned_check_accepts
from securecharge.transport import Envelope
from securecharge.verdict import Layer, Reason, Verdict

from .common import LEGACY_PORT, describe

# The meter registered the MD5 seal of its record with the operator. Honest record A is the one
# the meter produced; the attacker's twin B shares this MD5 (published Wang-Yu blocks + suffix).
SEALED_RECORD = build_pair(HONEST_STOP_WH, SUBSTITUTED_STOP_WH)[0]
PINNED_SEALS = {SEALED_RECORD[140:160].decode("ascii").strip(): md5_hex(SEALED_RECORD)}


def _sealed_record(envelope: Envelope) -> bytes | None:
    try:
        sample = envelope.payload["transactionData"][0]["sampledValue"][0]
    except (KeyError, IndexError, TypeError):
        return None
    if not isinstance(sample, dict) or sample.get("format") != "SignedData":
        return None
    return base64.b64decode(sample.get("value", ""), validate=True)


def check_seal(envelope: Envelope) -> tuple[bool, str] | None:
    """None when the message carries no sealed record; else (accepted, explanation)."""
    if envelope.action != "StopTransaction":
        return None
    try:
        record = _sealed_record(envelope)
    except ValueError:
        return False, "sealed meter record is not valid base64"
    if record is None:
        return None
    serial = record[140:160].decode("ascii", "replace").strip()
    pinned = PINNED_SEALS.get(serial)
    if pinned is None:
        return False, f"no MD5 seal registered for meter {serial!r}"
    if not pinned_check_accepts(envelope.call, pinned):
        return False, f"meter {serial} record does not match its pinned MD5 seal {pinned[:12]}..."
    return True, f"meter {serial} record matches its pinned MD5 seal {pinned[:12]}..."


def handler(csms: LegacyCsms):
    async def handle(socket):
        try:
            cp = charger_from_path(socket.request.path)
        except ValueError:
            await socket.close(code=1008, reason="expected /CHARGER-ID")
            return
        peer = socket.remote_address[0] if socket.remote_address else "?"
        async for wire in socket:
            try:
                envelope = Envelope.from_frame(wire)
            except (MessageError, ValueError):
                await socket.close(code=1008, reason="invalid frame")
                return
            seal = check_seal(envelope)
            if seal is not None and not seal[0]:
                verdict = Verdict(Layer.LEGACY, Reason.CHECKSUM_MISMATCH, seal[1], legacy=True)
                csms.store.log(verdict, at=int(time.time()), charge_point_id=cp)
            else:
                verdict = csms.receive(json.loads(wire), cp)
            reply = response_for(envelope.call, verdict)
            stamp = time.strftime("%H:%M:%S")
            status = "ACCEPTED" if verdict.accepted else f"REFUSED {verdict.reason.value}"
            print(f"{stamp}  {cp:<6} from {peer:<15} {describe(envelope.to_frame())}", flush=True)
            if seal is not None:
                print(f"{'':10}seal: {seal[1]}", flush=True)
            bill = ""
            if verdict.accepted and verdict.facts and "amount_paise" in verdict.facts:
                bill = f"  -> BILLED {format_inr(verdict.facts['amount_paise'], 'INR ')}"
            print(f"{'':10}[{status}] {verdict.detail}{bill}", flush=True)
            await socket.send(json.dumps(reply))

    return handle


async def main_async(host: str, port: int, database: str) -> None:
    store = Store(database)
    csms = LegacyCsms(store, "md5")
    try:
        async with serve(handler(csms), host, port, subprotocols=["ocpp1.6"], max_size=65536, compression=None):
            print(f"LEGACY CSMS (vulnerable model) on ws://{host}:{port}  MD5 checksum, no TLS, no authentication")
            print(f"Pinned meter seals: {PINNED_SEALS}", flush=True)
            await asyncio.Future()
    finally:
        store.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=LEGACY_PORT)
    parser.add_argument("--database", default="state/showcase-legacy.sqlite")
    args = parser.parse_args()
    try:
        asyncio.run(main_async(args.host, args.port, args.database))
    except KeyboardInterrupt:
        print("legacy CSMS stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
