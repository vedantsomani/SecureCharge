"""Acceptance checks for an installed gateway/backend pair (run on the Pi after install).

Each probe uses a fresh request ID. Only Heartbeats are accepted, so the checks
never open a transaction or create a bill.
"""

from __future__ import annotations
import asyncio
import json
import uuid
from typing import Any
from urllib.parse import urlsplit
from websockets.asyncio.client import connect
from websockets.exceptions import ConnectionClosed
from .deployment import upstream_context
from .gateway import MigrationGateway
from .keys import Keyring
from .legacy import add_legacy_integrity
from .messages import OcppCall, example_start
from .serialization import parse_json
from .transport import Envelope
from . import security


def _probe_id(name: str) -> str:
    return f"st-{name}-{uuid.uuid4().hex[:12]}"


async def run_selftest(
    *,
    keyring: Keyring,
    backend: str,
    gateway: str | None = None,
    cp: str = "CP-01",
    ca=None,
    cert=None,
    key=None,
    timeout: float = 10,
) -> dict[str, Any]:
    if not security.CP_RE.fullmatch(cp):
        raise ValueError("invalid charger identity")
    signer = MigrationGateway(keyring)
    checks: list[dict[str, Any]] = []

    def record(name: str, passed: bool, detail: str) -> None:
        checks.append({"check": name, "passed": passed, "detail": detail})

    async def exchange(url: str, protocol: str, wire: str, tls) -> Any:
        target = urlsplit(url)._replace(path="/" + cp).geturl()
        async with connect(
            target, ssl=tls, subprotocols=[protocol], proxy=None, open_timeout=5, max_size=65536, compression=None
        ) as socket:
            await socket.send(wire)
            return parse_json(await asyncio.wait_for(socket.recv(), timeout))

    def signed(call: OcppCall):
        result = signer.process(add_legacy_integrity(call).to_frame(), cp)
        if not result.forwarded:
            raise ValueError("self-test could not sign its probe: " + result.verdict.detail)
        return result.message

    async def to_backend(name: str, frame: dict[str, Any], expect: str | None) -> None:
        request = Envelope.from_frame(frame)
        try:
            reply = await exchange(backend, "securecharge.sc2", json.dumps(frame), tls)
            # Every reply to a keyed request must itself be authenticated.
            ocpp = security.verify_reply(reply, request, keyring, signer.clock.now())
        except ConnectionClosed as exc:
            # An unsigned request has no key to answer with; the backend refuses by closing.
            code = getattr(exc.rcvd, "code", None)
            refused = expect is not None and not request.security_present and code == 1008
            record(name, refused, f"connection closed by backend (code {code})")
            return
        except Exception as exc:
            record(name, False, f"{type(exc).__name__}: {exc}")
            return
        if expect is None:
            record(name, ocpp[0] == 3, "accepted; reply authenticated" if ocpp[0] == 3 else f"refused: {ocpp[3]}")
        else:
            got = ocpp[3] if ocpp[0] == 4 else "ACCEPTED"
            record(name, got == expect, f"refused with {got}" if ocpp[0] == 4 else "ACCEPTED (expected refusal)")

    tls = upstream_context(backend, ca, cert, key)

    if gateway:
        call = OcppCall(_probe_id("gw"), "Heartbeat", {})
        try:
            frame = await exchange(gateway, "ocpp1.6", json.dumps(call.to_frame()), upstream_context(gateway))
            record("gateway_round_trip", frame[0] == 3, "CALLRESULT via gateway and backend")
        except Exception as exc:
            record("gateway_round_trip", False, f"{type(exc).__name__}: {exc}")

    valid = signed(OcppCall(_probe_id("ok"), "Heartbeat", {}))
    await to_backend("signed_accepted", valid.to_frame(), None)
    await to_backend("replay_rejected", valid.to_frame(), "REPLAY")

    altered = signed(example_start(unique_id=_probe_id("alt"))).to_frame()
    altered["ocpp"][3]["meterStart"] += 1
    await to_backend("altered_rejected", altered, "BAD_TAG")

    unsigned = signed(OcppCall(_probe_id("legacy"), "Heartbeat", {})).to_frame()
    unsigned.pop("security")
    await to_backend("unsigned_rejected", unsigned, "MISSING_SECURITY")

    return {"charger": cp, "backend": backend, "passed": all(c["passed"] for c in checks), "checks": checks}
