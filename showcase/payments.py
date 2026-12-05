"""Operator payment service and driver app for the showcase. SIMULATED money only.

    python -m showcase.payments --port 8503 --keys secrets/showcase/keys.json

The flow a real charge-point operator runs, with a fictional wallet ("DemoPay") instead of a bank:

1. The charger screen shows a QR code -> the driver's phone opens /c/CP-01 (served from this laptop).
2. The driver picks a prepaid amount; DemoPay places a HOLD (pre-authorisation) for it.
3. The operator sends RemoteStartTransaction to the charger, signed with HMAC-SHA3-256 under the
   charger key; the charger starts a normal OCPP session with the app's idTag and a credit limit.
4. When the session ends, the bill is read from the CSMS ledger (the SecureCharge or the legacy CSMS),
   18 % GST is added, that amount is CAPTURED and the rest of the hold is RELEASED. An invoice is shown.

If an attacker rewrote the bill on the legacy path, settlement captures the forged amount: the
operator loses the revenue. No real payment details are ever collected.
"""

from __future__ import annotations

import argparse
import io
import traceback
import json
import re
import secrets
import sqlite3
import threading
import time
from http import HTTPStatus
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

from securecharge.crypto import hmac_sha3_256_hex
from securecharge.messages import DEFAULT_TARIFF_PAISE_PER_KWH
from securecharge.serialization import canonical_json

from .common import STATIC, JsonHandler, read_ro

PAY_PORT = 8503
GST_RATE = 0.18
HOLD_EXPIRY_SECONDS = 180
AMOUNT_RANGE = (5_000, 200_000)  # INR 50 to INR 2,000

SCHEMA = """
CREATE TABLE IF NOT EXISTS orders (
    id TEXT PRIMARY KEY, cp TEXT NOT NULL, amount_paise INTEGER NOT NULL, status TEXT NOT NULL,
    created REAL NOT NULL, updated REAL NOT NULL, payment_ref TEXT, id_tag TEXT, mode TEXT,
    transaction_id INTEGER, charger_energy_wh INTEGER, billed_energy_wh INTEGER, billed_paise INTEGER,
    gst_paise INTEGER, captured_paise INTEGER, released_paise INTEGER, note TEXT
);
"""


def gst(paise: int) -> int:
    return round(paise * GST_RATE)


class Payments:
    def __init__(self, database: Path, keys: Path, secure_db: Path, legacy_db: Path) -> None:
        self.lock = threading.RLock()
        database.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(database, check_same_thread=False, isolation_level=None, timeout=10)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        self.ledgers = {"secure": secure_db, "legacy": legacy_db}
        config = json.loads(keys.read_text(encoding="utf-8"))
        self.kid = config["active_kid"]
        self.key = bytes.fromhex(config["keys"][self.kid])
        self.chargers: dict[str, dict[str, Any]] = {}
        self.queues: dict[str, list[dict[str, Any]]] = {}

    # ------------------------------------------------------------------ storage helpers
    def _order(self, order_id: str) -> dict[str, Any] | None:
        row = self.db.execute("SELECT * FROM orders WHERE id = ?", (order_id,)).fetchone()
        return dict(row) if row else None

    def _update(self, order_id: str, **fields: Any) -> None:
        fields["updated"] = time.time()
        columns = ", ".join(f"{name} = ?" for name in fields)
        self.db.execute(f"UPDATE orders SET {columns} WHERE id = ?", (*fields.values(), order_id))

    def _command(self, cp: str, action: str, payload: dict[str, Any], **extra: Any) -> None:
        body = {
            "cp": cp,
            "uid": secrets.token_hex(8),
            "action": action,
            "payload": payload,
            "ts": int(time.time()),
            "kid": self.kid,
            **extra,
        }
        body["tag"] = hmac_sha3_256_hex(self.key, canonical_json(body))
        self.queues.setdefault(cp, []).append(body)

    def charger_view(self, cp: str) -> dict[str, Any]:
        with self.lock:
            entry = self.chargers.get(cp)
            online = bool(entry) and time.time() - entry["seen"] < 5
            status = entry["status"] if entry else {}
            return {
                "cp": cp,
                "online": online,
                "state": status.get("state") if online else "offline",
                "mode": status.get("mode"),
                "ev": status.get("ev"),
                "session": status.get("session"),
                "charger_kw": status.get("charger_kw", 50),
                "tariff_paise": DEFAULT_TARIFF_PAISE_PER_KWH,
                "gst_pct": round(GST_RATE * 100),
            }

    # ------------------------------------------------------------------ driver app API
    def create(self, body: dict[str, Any]) -> dict[str, Any]:
        cp, amount = str(body.get("cp", "")), int(body.get("amount_paise", 0))
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", cp):
            return {"ok": False, "error": "unknown charger"}
        if not AMOUNT_RANGE[0] <= amount <= AMOUNT_RANGE[1]:
            return {"ok": False, "error": "choose between INR 50 and INR 2,000"}
        view = self.charger_view(cp)
        if view["state"] != "preparing":
            return {"ok": False, "error": "plug in your vehicle first" if view["online"] else "charger offline"}
        order_id = "ORD-" + secrets.token_hex(3).upper()
        now = time.time()
        with self.lock:
            self.db.execute(
                "INSERT INTO orders (id, cp, amount_paise, status, created, updated) VALUES (?, ?, ?, 'created', ?, ?)",
                (order_id, cp, amount, now, now),
            )
        return {"ok": True, "order": order_id}

    def get(self, order_id: str) -> dict[str, Any]:
        with self.lock:
            order = self._order(order_id)
            if not order:
                return {"ok": False, "error": "unknown order"}
            self._expire(order)
            order = self._order(order_id)
        live = None
        view = self.charger_view(order["cp"])
        session = view.get("session") or {}
        if session.get("order") == order_id:
            live = {
                **session,
                "ev": view.get("ev"),
                "state": view["state"],
                "power_kw": (view.get("ev") or {}).get("power_kw"),
            }
        return {"ok": True, "order": order, "live": live, "charger": view}

    def approve(self, order_id: str) -> dict[str, Any]:
        with self.lock:
            order = self._order(order_id)
            if not order or order["status"] != "created":
                return {"ok": False, "error": "this payment can no longer be approved"}
            id_tag = "APP-" + secrets.token_hex(3).upper()
            reference = "".join(secrets.choice("0123456789") for _ in range(12))
            self._update(order_id, status="authorized", payment_ref=reference, id_tag=id_tag, note="hold placed")
            self._command(
                order["cp"],
                "RemoteStartTransaction",
                {"connectorId": 1, "idTag": id_tag},
                order=order_id,
                limit_paise=order["amount_paise"],
            )
        return {"ok": True}

    def decline(self, order_id: str) -> dict[str, Any]:
        with self.lock:
            order = self._order(order_id)
            if order and order["status"] == "created":
                self._update(order_id, status="declined", note="declined in DemoPay")
        return {"ok": True}

    def stop(self, order_id: str) -> dict[str, Any]:
        with self.lock:
            order = self._order(order_id)
            if not order or order["status"] != "charging" or order["transaction_id"] is None:
                return {"ok": False, "error": "no running session for this payment"}
            self._command(
                order["cp"], "RemoteStopTransaction", {"transactionId": order["transaction_id"]}, order=order_id
            )
        return {"ok": True}

    def _expire(self, order: dict[str, Any]) -> None:
        if order["status"] == "authorized" and time.time() - order["updated"] > HOLD_EXPIRY_SECONDS:
            self._update(
                order["id"],
                status="released",
                captured_paise=0,
                released_paise=order["amount_paise"],
                note="charger did not start; hold released",
            )

    # ------------------------------------------------------------------ charger channel
    def sync(self, cp: str, body: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            self.chargers[cp] = {"status": body.get("status") or {}, "seen": time.time()}
            for result in body.get("results") or []:
                self._apply(result)
            self._settle_pending()
            commands, self.queues[cp] = self.queues.get(cp, []), []
        return {"ok": True, "commands": commands}

    def _apply(self, result: dict[str, Any]) -> None:
        if "command" in result:
            outcome = result["command"]
            order = self._order(str(outcome.get("order")))
            if order and outcome.get("status") == "Rejected" and order["status"] == "authorized":
                self._update(
                    order["id"],
                    status="released",
                    captured_paise=0,
                    released_paise=order["amount_paise"],
                    note=f"charger refused the start ({outcome.get('reason')}); hold released",
                )
            return
        order = self._order(str(result.get("order")))
        if not order:
            return
        event = result.get("event")
        if event == "started":
            self._update(
                order["id"],
                status="charging",
                transaction_id=result.get("transaction_id"),
                mode=result.get("mode"),
                note="charging",
            )
        elif event == "start_failed":
            self._update(
                order["id"],
                status="released",
                captured_paise=0,
                released_paise=order["amount_paise"],
                note="operator refused the session; hold released",
            )
        elif event == "finished":
            self._update(
                order["id"],
                status="settling",
                charger_energy_wh=result.get("energy_wh"),
                note="waiting for the operator's final bill",
            )

    def _settle_pending(self) -> None:
        for order in self.db.execute("SELECT * FROM orders WHERE status = 'settling'").fetchall():
            ledger = self.ledgers.get(order["mode"])
            rows = (
                read_ro(
                    ledger,
                    "SELECT energy_wh, amount_paise FROM ledger WHERE transaction_id = ? AND charge_point_id = ? "
                    "ORDER BY id DESC LIMIT 1",
                    (order["transaction_id"], order["cp"]),
                )
                if ledger
                else []
            )
            if not rows:
                continue
            billed = rows[0]["amount_paise"]
            tax = gst(billed)
            captured = min(billed + tax, order["amount_paise"])
            note = "settled"
            if order["charger_energy_wh"] and rows[0]["energy_wh"] < order["charger_energy_wh"] * 0.5:
                note = "settled; operator billed far less energy than the charger delivered"
            self._update(
                order["id"],
                status="settled",
                billed_energy_wh=rows[0]["energy_wh"],
                billed_paise=billed,
                gst_paise=tax,
                captured_paise=captured,
                released_paise=order["amount_paise"] - captured,
                note=note,
            )

    def qr_svg(self, cp: str, host: str) -> bytes:
        import segno

        buffer = io.BytesIO()
        segno.make(f"http://{host}/c/{cp}", error="m").save(
            buffer, kind="svg", scale=8, border=2, dark="#0b1320", light="#ffffff"
        )
        return buffer.getvalue()


class PaymentHandler(JsonHandler):
    MAX_BODY = 65536

    def do_GET(self) -> None:  # noqa: N802
        try:
            self._get()
        except Exception as exc:  # noqa: BLE001 - a live demo must answer, never drop the connection
            traceback.print_exc()
            self._json(
                {"ok": False, "error": f"internal error: {type(exc).__name__}"}, HTTPStatus.INTERNAL_SERVER_ERROR
            )

    def _get(self) -> None:
        path = self.path.split("?", 1)[0]
        app: Payments = self.server.app
        if re.fullmatch(r"/(c/[A-Za-z0-9_.-]+|s/ORD-[0-9A-F]{6})", path):
            self._send(HTTPStatus.OK, (STATIC / "driver.html").read_bytes(), "text/html; charset=utf-8")
        elif re.fullmatch(r"/pay/ORD-[0-9A-F]{6}", path):
            self._send(HTTPStatus.OK, (STATIC / "demopay.html").read_bytes(), "text/html; charset=utf-8")
        elif match := re.fullmatch(r"/qr/([A-Za-z0-9_.-]+)\.svg", path):
            host = self.headers.get("Host") or f"127.0.0.1:{PAY_PORT}"
            self._send(HTTPStatus.OK, app.qr_svg(match.group(1), host), "image/svg+xml")
        elif match := re.fullmatch(r"/api/charger/([A-Za-z0-9_.-]+)", path):
            self._json(app.charger_view(match.group(1)))
        elif match := re.fullmatch(r"/api/orders/(ORD-[0-9A-F]{6})", path):
            self._json(app.get(match.group(1)))
        elif path == "/":
            self.send_response(HTTPStatus.FOUND)
            self.send_header("Location", "/c/CP-01")
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self._send(HTTPStatus.NOT_FOUND, b"not found", "text/plain")

    def do_POST(self) -> None:  # noqa: N802
        path = self.path.split("?", 1)[0]
        app: Payments = self.server.app
        length = int(self.headers.get("Content-Length") or 0)
        if length > self.MAX_BODY:
            self._send(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, b"too large", "text/plain")
            return
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(body, dict):
                raise ValueError("expected a JSON object")
            if path == "/api/orders":
                self._json(app.create(body))
            elif match := re.fullmatch(r"/api/orders/(ORD-[0-9A-F]{6})/(approve|decline|stop)", path):
                self._json(getattr(app, match.group(2))(match.group(1)))
            elif match := re.fullmatch(r"/api/charger/([A-Za-z0-9_.-]+)/sync", path):
                self._json(app.sync(match.group(1), body))
            else:
                self._send(HTTPStatus.NOT_FOUND, b"not found", "text/plain")
        except (ValueError, TypeError) as exc:
            self._json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
        except Exception as exc:  # noqa: BLE001
            traceback.print_exc()
            self._json(
                {"ok": False, "error": f"internal error: {type(exc).__name__}"}, HTTPStatus.INTERNAL_SERVER_ERROR
            )


def main() -> int:
    parser = argparse.ArgumentParser(description="SecureCharge showcase payment service and driver app (simulated)")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=PAY_PORT)
    parser.add_argument("--keys", type=Path, default=Path("secrets/showcase/keys.json"))
    parser.add_argument("--database", type=Path, default=Path("state/showcase-payments.sqlite"))
    parser.add_argument("--secure-db", type=Path, default=Path("state/showcase-backend.sqlite"))
    parser.add_argument("--legacy-db", type=Path, default=Path("state/showcase-legacy.sqlite"))
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), PaymentHandler)
    server.daemon_threads = True
    server.app = Payments(args.database, args.keys, args.secure_db, args.legacy_db)
    print(f"Payments and driver app on http://{args.host}:{args.port}  (DemoPay is simulated; no real money)")
    print(f"Remote-start commands signed with HMAC-SHA3-256 under key id {server.app.kid}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
