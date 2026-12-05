"""SC2-DT over real WebSockets against an INDEPENDENT OCPP 1.6 implementation.

The unmodified CSMS here is built on the third-party ``ocpp`` library (Mobility
House), which validates every CALL against the official OCPP 1.6 JSON schemas
(``additionalProperties: false``). It is given handlers for StartTransaction
and StopTransaction only; we do not touch its parser. Two variants:

* ``library default``: no DataTransfer handler, so the library itself answers
  the tag carrier with CALLERROR NotImplemented;
* ``spec vendor policy``: a DataTransfer handler answering UnknownVendorId,
  which is what OCPP 1.6 prescribes for an unrecognised vendorId.

In both, the protected CALLs pass the library's strict validation unchanged.
The same traffic sent to SecureCharge's upgraded CSMS is authenticated.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

from websockets.asyncio.client import connect
from websockets.asyncio.server import serve
from websockets.exceptions import ConnectionClosed

from .backend import Mode, SecureCsms
from .clock import FakeClock
from .inband import CP, SIGN_AT, InbandCsms, seal
from .keys import Keyring
from .messages import example_start, example_stop
from .serialization import parse_json
from .storage import Store


def _stock_csms_class(answer_data_transfer: bool, received: list[tuple[str, Any]]):
    from ocpp.routing import on
    from ocpp.v16 import ChargePoint, call_result
    from ocpp.v16.enums import Action, AuthorizationStatus, DataTransferStatus

    class StockCsms(ChargePoint):
        @on(Action.start_transaction)
        def on_start(self, connector_id, id_tag, meter_start, timestamp, **_):
            received.append(("StartTransaction", meter_start))
            return call_result.StartTransaction(
                transaction_id=4242, id_tag_info={"status": AuthorizationStatus.accepted}
            )

        @on(Action.stop_transaction)
        def on_stop(self, meter_stop, timestamp, transaction_id, **_):
            received.append(("StopTransaction", meter_stop))
            return call_result.StopTransaction(id_tag_info={"status": AuthorizationStatus.accepted})

    if answer_data_transfer:

        class SpecCsms(StockCsms):
            @on(Action.data_transfer)
            def on_data_transfer(self, vendor_id, **_):
                received.append(("DataTransfer", vendor_id))
                return call_result.DataTransfer(status=DataTransferStatus.unknown_vendor_id)

        return SpecCsms
    return StockCsms


def _upgraded_handler(csms: InbandCsms):
    async def handle(socket):
        cp = socket.request.path.strip("/")
        async for wire in socket:
            reply = await asyncio.to_thread(csms.handle, parse_json(wire), cp)
            await socket.send(json.dumps(reply))

    return handle


async def _drive(url: str, keyring: Keyring) -> list[dict[str, Any]]:
    """An SC2-DT gateway: DataTransfer tag, then the unchanged CALL, for a 12.5 kWh session."""
    exchanges = []
    async with connect(url, subprotocols=["ocpp1.6"], proxy=None, open_timeout=5) as socket:
        if socket.subprotocol != "ocpp1.6":
            raise RuntimeError("CSMS did not negotiate the ocpp1.6 subprotocol")
        txid = None
        for call in (example_start(48_000, unique_id="io-start"), None):
            call = call or example_stop(txid, 60_500, unique_id="io-stop")
            carrier, call = seal(call, keyring, ts=SIGN_AT, charge_point_id=CP)
            await socket.send(json.dumps(carrier.to_frame()))
            carrier_reply = json.loads(await asyncio.wait_for(socket.recv(), 5))
            await socket.send(json.dumps(call.to_frame()))
            call_reply = json.loads(await asyncio.wait_for(socket.recv(), 5))
            if call.action == "StartTransaction" and call_reply[0] == 3:
                txid = call_reply[2]["transactionId"]
            exchanges.append({"action": call.action, "carrier_reply": carrier_reply, "call_reply": call_reply})
            if txid is None:
                break
    return exchanges


async def run_async() -> dict[str, Any]:
    keyring = Keyring({"gw-1": bytes(range(32))}, "gw-1", {"gw-1": CP})
    results: dict[str, Any] = {"subprotocol": "ocpp1.6", "charger": CP}
    for name, answer_dt in (("stock_library_default", False), ("stock_spec_vendor_policy", True)):
        received: list[tuple[str, Any]] = []
        csms_class = _stock_csms_class(answer_dt, received)

        async def on_connect(socket, csms_class=csms_class):
            try:
                await csms_class(socket.request.path.strip("/"), socket).start()
            except ConnectionClosed:
                pass

        async with serve(on_connect, "127.0.0.1", 0, subprotocols=["ocpp1.6"]) as server:
            port = server.sockets[0].getsockname()[1]
            exchanges = await _drive(f"ws://127.0.0.1:{port}/{CP}", keyring)
        results[name] = {"exchanges": exchanges, "business_calls_received": received}

    store = Store()
    upgraded = InbandCsms(SecureCsms(keyring, store, FakeClock(SIGN_AT), mode=Mode.ENFORCE, legacy_algorithm=None))
    async with serve(_upgraded_handler(upgraded), "127.0.0.1", 0, subprotocols=["ocpp1.6"]) as server:
        port = server.sockets[0].getsockname()[1]
        exchanges = await _drive(f"ws://127.0.0.1:{port}/{CP}", keyring)
    results["securecharge_upgraded_enforce"] = {
        "exchanges": exchanges,
        "ledger": store.ledger_rows("securecharge"),
        "enrolled": store.security_required(CP),
    }
    store.close()
    return results


def run() -> dict[str, Any]:
    # The library logs its own NotImplemented reply at ERROR level; that reply is the expected result.
    library_log = logging.getLogger("ocpp")
    previous = library_log.level
    library_log.setLevel(logging.CRITICAL)
    try:
        return asyncio.run(run_async())
    finally:
        library_log.setLevel(previous)
