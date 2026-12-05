"""Shared pieces for the showcase programs: ports, OCPP builders, WebSocket and HTTP helpers."""

from __future__ import annotations

import inspect
import json
import traceback
import sqlite3
import time
import uuid
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any, Callable

from websockets.sync.client import connect as _ws_connect

from securecharge.messages import OcppCall, iso_timestamp

LEGACY_PORT = 9100  # vulnerable legacy CSMS: plain ws://, MD5 vendor checksum, no authentication
RELAY_PORT = 9200  # attacker's intercepting relay
KIOSK_PORT = 8080  # charger screen on the Pi
ATTACK_UI_PORT = 8666  # attacker console (localhost only)
OPERATOR_PORT = 8502  # side-by-side CSMS operator console
CP = "CP-01"
DRIVER_TAG = "RFID-7G3K21"
STATIC = Path(__file__).with_name("static")
_PROXY_KW = {"proxy": None} if "proxy" in inspect.signature(_ws_connect).parameters else {}


def ws_connect(url: str, **kwargs: Any):
    """Sync WebSocket client with the options every showcase program uses."""
    options = {"open_timeout": 5, "close_timeout": 2, "max_size": 65536, "compression": None, **_PROXY_KW}
    options.update(kwargs)
    return _ws_connect(url, **options)


def uid(kind: str) -> str:
    return f"{uuid.uuid4().hex[:16]}-{kind}"[:36]


def start_call(meter_start: int, *, connector: int = 1, id_tag: str = DRIVER_TAG, at: int | None = None) -> OcppCall:
    payload = {
        "connectorId": connector,
        "idTag": id_tag,
        "meterStart": meter_start,
        "timestamp": iso_timestamp(at or int(time.time())),
    }
    return OcppCall(uid("start"), "StartTransaction", payload).validate()


def stop_call(transaction_id: int, meter_stop: int, *, id_tag: str = DRIVER_TAG, at: int | None = None) -> OcppCall:
    payload = {
        "transactionId": transaction_id,
        "idTag": id_tag,
        "meterStop": meter_stop,
        "timestamp": iso_timestamp(at or int(time.time())),
        "reason": "Local",
    }
    return OcppCall(uid("stop"), "StopTransaction", payload).validate()


def describe(frame: Any) -> str:
    """One readable line for an OCPP frame, a vendor envelope or an SC2 reply."""
    if isinstance(frame, dict):
        inner = frame.get("ocpp")
        prefix = (
            "SC2-signed "
            if "security" in frame or "tag" in frame
            else ("MD5-checksummed " if frame.get("legacy") else "")
        )
        return prefix + describe(inner)
    if not isinstance(frame, list) or not frame:
        return "unreadable frame"
    if frame[0] == 2 and len(frame) == 4:
        payload = frame[3] if isinstance(frame[3], dict) else {}
        keys = ("connectorId", "transactionId", "idTag", "meterStart", "meterStop")
        details = ", ".join(f"{k}={payload[k]}" for k in keys if k in payload)
        return f"{frame[2]}({details})"
    if frame[0] == 3 and len(frame) == 3:
        payload = frame[2] if isinstance(frame[2], dict) else {}
        if "transactionId" in payload:
            return f"accepted: transactionId={payload['transactionId']}"
        return "accepted"
    if frame[0] == 4 and len(frame) >= 4:
        return f"REFUSED: {frame[3]}"
    return "unknown frame"


def read_ro(db: Path, query: str, args: tuple = ()) -> list[sqlite3.Row]:
    """Read-only query against a CSMS database that another process is writing."""
    if not db.exists():
        return []
    connection = sqlite3.connect(f"file:{db.as_posix()}?mode=ro", uri=True, timeout=2)
    try:
        connection.row_factory = sqlite3.Row
        return connection.execute(query, args).fetchall()
    except sqlite3.Error:
        return []
    finally:
        connection.close()


class JsonHandler(BaseHTTPRequestHandler):
    """Minimal JSON/static HTTP handler; subclasses fill ROUTES and PAGE."""

    PAGE = "index.html"
    PAGES: dict[str, str] = {}
    MAX_BODY = 8192
    GET_ROUTES: dict[str, Callable[..., Any]] = {}
    POST_ROUTES: dict[str, Callable[..., Any]] = {}
    server_version = "SecureChargeShowcase"
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - signature from the base class
        return  # keep the presenter's terminal clean

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, value: Any, status: int = HTTPStatus.OK) -> None:
        self._send(status, json.dumps(value).encode("utf-8"), "application/json")

    def do_GET(self) -> None:  # noqa: N802 - http.server naming
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html") or path in self.PAGES:
            page = self.PAGES.get(path, self.PAGE)
            self._send(HTTPStatus.OK, (STATIC / page).read_bytes(), "text/html; charset=utf-8")
        elif path in self.GET_ROUTES:
            try:
                self._json(self.GET_ROUTES[path](self.server.app))
            except Exception as exc:  # noqa: BLE001
                traceback.print_exc()
                self._json(
                    {"ok": False, "error": f"internal error: {type(exc).__name__}"}, HTTPStatus.INTERNAL_SERVER_ERROR
                )
        else:
            self._send(HTTPStatus.NOT_FOUND, b"not found", "text/plain")

    def do_POST(self) -> None:  # noqa: N802 - http.server naming
        path = self.path.split("?", 1)[0]
        length = int(self.headers.get("Content-Length") or 0)
        if path not in self.POST_ROUTES or length > self.MAX_BODY:
            self._send(HTTPStatus.NOT_FOUND, b"not found", "text/plain")
            return
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
            if not isinstance(body, dict):
                raise ValueError("expected a JSON object")
            self._json(self.POST_ROUTES[path](self.server.app, body))
        except (ValueError, TypeError) as exc:
            self._json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
        except Exception as exc:  # noqa: BLE001 - a live demo must answer, never drop the connection
            traceback.print_exc()
            self._json(
                {"ok": False, "error": f"internal error: {type(exc).__name__}"}, HTTPStatus.INTERNAL_SERVER_ERROR
            )
