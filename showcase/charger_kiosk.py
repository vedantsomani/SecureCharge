"""Charger controller and screen for the showcase. Runs on the Pi and drives real OCPP 1.6 traffic.

    python -m showcase.charger_kiosk --port 8080 --legacy-url ws://vedant-book6.local:9100 \
        --operator-url http://vedant-book6.local:8503 --keys /etc/securecharge/keys.json

Pages: http://<pi>:8080 (charger screen) and http://<pi>:8080/ev (the electric vehicle simulator).

What a real charger does, and this one does too:
* BootNotification when it starts, MeterValues every few seconds while charging (energy, power,
  state of charge), StartTransaction / StopTransaction with the driver's idTag;
* sessions started by an RFID card (postpaid account) or remotely by the operator after the driver
  paid in the app (prepaid: the charger stops itself when the prepaid amount is used up);
* RemoteStartTransaction / RemoteStopTransaction from the operator. In this showcase those commands
  arrive on a polled command channel and are authenticated with HMAC-SHA3-256 under the charger key;
* an EV simulator: battery size, state of charge, the vehicle's power limit and a taper above 80 %.

Two firmware profiles: SecureCharge retrofit (local gateway -> SC2 tag -> mutual TLS, custody journal)
and legacy firmware (MD5 vendor checksum over plain ws://). The meter is simulated at 60x speed.
"""

from __future__ import annotations

import argparse
import json
import socket as pysocket
import threading
import time
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from websockets.exceptions import ConnectionClosed, InvalidHandshake, InvalidURI

from securecharge.crypto import verify_hmac_sha3_256
from securecharge.legacy import add_legacy_integrity
from securecharge.messages import DEFAULT_TARIFF_PAISE_PER_KWH, OcppCall, iso_timestamp, price_for
from securecharge.serialization import canonical_json

from .common import CP, DRIVER_TAG, KIOSK_PORT, JsonHandler, describe, start_call, stop_call, uid, ws_connect

CHARGER_KW = 50.0
SPEEDUP = 60.0
GST_RATE = 0.18
METER_INTERVAL = 4.0  # real seconds between MeterValues
SECURE, LEGACY = "secure", "legacy"
VEHICLES = {
    "hatch": {"name": "Compact hatchback EV", "capacity_wh": 30_000, "max_kw": 30.0, "km_per_kwh": 7.5},
    "suv": {"name": "Family SUV EV", "capacity_wh": 45_000, "max_kw": 50.0, "km_per_kwh": 6.5},
    "sedan": {"name": "Long-range sedan EV", "capacity_wh": 72_000, "max_kw": 50.0, "km_per_kwh": 6.0},
}


def with_gst(paise: int) -> int:
    return paise + round(paise * GST_RATE)


class Vehicle:
    def __init__(self, model: str = "suv", soc: float = 0.22, target: float = 0.8) -> None:
        self.model, self.soc, self.target, self.plugged = model, soc, target, False

    @property
    def spec(self) -> dict[str, Any]:
        return VEHICLES[self.model]

    def accept_kw(self) -> float:
        """Power the vehicle accepts now: its own limit, tapering above 80 % state of charge."""
        limit = min(CHARGER_KW, self.spec["max_kw"])
        if self.soc > 0.8:
            limit *= max(0.12, (1.0 - self.soc) / 0.2)
        return limit if self.soc < 0.999 else 0.0

    def view(self, power_kw: float) -> dict[str, Any]:
        return {
            "model": self.model,
            "name": self.spec["name"],
            "capacity_kwh": self.spec["capacity_wh"] / 1000,
            "max_kw": self.spec["max_kw"],
            "soc_pct": round(self.soc * 100, 1),
            "target_pct": round(self.target * 100),
            "plugged": self.plugged,
            "power_kw": round(power_kw, 1),
            "range_km": round(self.soc * self.spec["capacity_wh"] / 1000 * self.spec["km_per_kwh"]),
        }


class Kiosk:
    def __init__(
        self, gateway_url: str, legacy_url: str, operator_url: str, keys: Path | None, state_file: Path, mode: str
    ) -> None:
        self.lock = threading.RLock()
        self.gateway_url, self.legacy_url = gateway_url.rstrip("/"), legacy_url.rstrip("/")
        self.operator_url, self.state_file, self.mode = operator_url.rstrip("/"), state_file, mode
        self.state = "available"  # available | preparing | authorizing | charging | stopping | done | error
        self.meter_wh = 48_000
        self.ev = Vehicle()
        self.session: dict[str, Any] | None = None
        self.receipt: dict[str, Any] | None = None
        self.message = ""
        self.waiting_since: float | None = None
        self.power_kw = 0.0
        self.link = {"status": "unknown", "detail": "no request sent yet"}
        self.operator: dict[str, Any] = {"reachable": False, "ip": None, "checked": 0.0}
        self.events: list[str] = []
        self.results: list[dict[str, Any]] = []
        self.seen_commands: dict[str, float] = {}
        self.keys = self._load_keys(keys)
        self._meter_busy = False
        self._last_tick = self._last_meter = 0.0
        self._resume: str | None = None
        self._load()

    # ------------------------------------------------------------------ persistence and helpers
    @staticmethod
    def _load_keys(path: Path | None) -> dict[str, bytes]:
        try:
            config = json.loads(path.read_text(encoding="utf-8")) if path else {}
            return {kid: bytes.fromhex(key) for kid, key in config.get("keys", {}).items()}
        except (OSError, ValueError):
            return {}

    def _load(self) -> None:
        try:
            saved = json.loads(self.state_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        self.meter_wh = int(saved.get("meter_wh", self.meter_wh))
        self.mode = saved.get("mode") if saved.get("mode") in (SECURE, LEGACY) else self.mode
        self.legacy_url = saved.get("legacy_url", self.legacy_url)
        ev = saved.get("ev") or {}
        if ev.get("model") in VEHICLES:
            self.ev = Vehicle(ev["model"], float(ev.get("soc", 0.22)), float(ev.get("target", 0.8)))
            self.ev.plugged = bool(ev.get("plugged"))
        pending = saved.get("open_session")
        if isinstance(pending, dict) and ("transaction_id" in pending or "start_frame" in pending):
            # A real charger never forgets a session: resend the SAME request (same unique ID), so the
            # gateway's custody journal answers with the original result instead of opening a new one.
            self.session, self.ev.plugged = pending, True
            if "stop_frame" in pending:
                self.state, self._resume = "stopping", "stop"
            elif "transaction_id" in pending:
                self.state, self._last_tick = "charging", time.monotonic()
            else:
                self.state, self._resume = "authorizing", "start"
            self.message = "Unfinished session restored after a restart."
        elif self.ev.plugged:
            self.state = "preparing"

    def _save(self) -> None:
        open_session = self.session if self.session and self.state in ("authorizing", "charging", "stopping") else None
        data = {
            "meter_wh": self.meter_wh,
            "mode": self.mode,
            "legacy_url": self.legacy_url,
            "ev": {"model": self.ev.model, "soc": self.ev.soc, "target": self.ev.target, "plugged": self.ev.plugged},
            "open_session": open_session,
        }
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        self.state_file.write_text(json.dumps(data), encoding="utf-8")

    def _event(self, text: str) -> None:
        self.events = ([f"{time.strftime('%H:%M:%S')}  {text}"] + self.events)[:10]

    def _operator_ip(self) -> str | None:
        now = time.monotonic()
        if now - self.operator["checked"] > 30 or self.operator["ip"] is None:
            self.operator["checked"] = now
            try:
                self.operator["ip"] = pysocket.gethostbyname(urlsplit(self.operator_url).hostname or "")
            except OSError:
                pass
        return self.operator["ip"]

    # ------------------------------------------------------------------ view
    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            session = None
            if self.session:
                energy = int(self.session["energy_wh"])
                cost = price_for(energy)
                session = {
                    "transaction_id": self.session.get("transaction_id"),
                    "meter_start": self.session["meter_start"],
                    "energy_wh": energy,
                    "cost_paise": cost,
                    "total_paise": with_gst(cost),
                    "limit_paise": self.session.get("limit_paise"),
                    "virtual_seconds": int(self.session.get("virtual_seconds", 0)),
                    "mode": self.session["mode"],
                    "source": self.session.get("source"),
                    "id_tag": self.session.get("id_tag"),
                    "order": self.session.get("order"),
                }
            waiting = None if self.waiting_since is None else round(time.monotonic() - self.waiting_since, 1)
            link = self.link
            if waiting is not None and waiting >= 6 and link["status"] != "offline":
                held = (self.session or {}).get("mode", self.mode) == SECURE
                link = {
                    "status": "offline",
                    "detail": f"no answer for {int(waiting)} s; "
                    + ("request held in the gateway's custody journal" if held else "legacy firmware keeps retrying"),
                }
            ip = self.operator["ip"]
            port = urlsplit(self.operator_url).port or 8503
            return {
                "state": self.state,
                "mode": self.mode,
                "legacy_url": self.legacy_url,
                "power_kw": round(self.power_kw, 1) if self.state == "charging" else 0.0,
                "charger_kw": CHARGER_KW,
                "tariff_paise": DEFAULT_TARIFF_PAISE_PER_KWH,
                "gst_pct": round(GST_RATE * 100),
                "meter_wh": self.meter_wh + (int(self.session["energy_wh"]) if self.session else 0),
                "ev": self.ev.view(self.power_kw if self.state == "charging" else 0.0),
                "vehicles": {k: v["name"] for k, v in VEHICLES.items()},
                "session": session,
                "receipt": self.receipt,
                "message": self.message,
                "waiting_seconds": waiting,
                "link": link,
                "pay": {
                    "available": self.operator["reachable"],
                    "qr_url": f"http://{ip}:{port}/qr/{CP}.svg" if ip else None,
                    "app_url": f"http://{ip}:{port}/c/{CP}" if ip else None,
                },
                "commands_authenticated": bool(self.keys),
                "events": self.events,
                "charger": CP,
            }

    # ------------------------------------------------------------------ vehicle (EV simulator)
    def vehicle(self, body: dict[str, Any]) -> dict[str, Any]:
        action = body.get("action")
        idle = ("available", "preparing", "done", "error")
        with self.lock:
            if action == "plug":
                if not self.ev.plugged:
                    self.ev.plugged = True
                    if self.state in ("available", "done", "error"):
                        self.state, self.receipt, self.message = "preparing", None, ""
                    self._event(f"vehicle connected: {self.ev.spec['name']} at {self.ev.soc * 100:.0f} %")
            elif action == "unplug":
                if self.state == "charging":
                    self.ev.plugged = False
                    self._event("vehicle unplugged during charging")
                    self._begin_stop("EVDisconnected", "Vehicle unplugged.")
                elif self.state in ("authorizing", "stopping"):
                    return {"ok": False, "error": "wait for the operator to answer"}
                else:
                    self.ev.plugged = False
                    self.state, self.message = "available", ""
                    self._event("vehicle unplugged")
            elif action == "model" and body.get("model") in VEHICLES and self.state in idle:
                self.ev.model = body["model"]
            elif action == "soc" and self.state in idle:
                self.ev.soc = min(max(float(body.get("value", 22)) / 100, 0.0), 0.99)
            elif action == "target":
                self.ev.target = min(max(float(body.get("value", 80)) / 100, 0.2), 1.0)
            else:
                return {"ok": False, "error": "not possible right now"}
            self._save()
        return {"ok": True}

    # ------------------------------------------------------------------ sessions
    def start(
        self,
        *,
        id_tag: str = DRIVER_TAG,
        source: str = "card",
        limit_paise: int | None = None,
        order: str | None = None,
    ) -> dict[str, Any]:
        with self.lock:
            if not self.ev.plugged:
                return {"ok": False, "error": "no vehicle connected"}
            if self.state not in ("preparing", "done", "error"):
                return {"ok": False, "error": f"cannot start while {self.state}"}
            self.state, self.message, self.receipt = "authorizing", "", None
            self.session = {
                "mode": self.mode,
                "meter_start": self.meter_wh,
                "energy_wh": 0.0,
                "virtual_seconds": 0.0,
                "id_tag": id_tag,
                "source": source,
                "limit_paise": limit_paise,
                "order": order,
                "soc_start": round(self.ev.soc * 100, 1),
                "start_frame": start_call(self.meter_wh, id_tag=id_tag).to_frame(),
            }
            self._save()
        threading.Thread(target=self._run_start, daemon=True).start()
        return {"ok": True}

    def stop(self, reason: str = "Local", note: str = "") -> dict[str, Any]:
        with self.lock:
            if self.state != "charging" or not self.session:
                return {"ok": False, "error": f"cannot stop while {self.state}"}
            self._begin_stop(reason, note)
        return {"ok": True}

    def _begin_stop(self, reason: str, note: str) -> None:
        self.state, self.power_kw = "stopping", 0.0
        self.session["stop_reason"], self.session["stop_note"] = reason, note
        energy = int(self.session["energy_wh"])
        call = stop_call(
            self.session["transaction_id"], self.session["meter_start"] + energy, id_tag=self.session["id_tag"]
        )
        payload = {**call.payload, "reason": reason}
        self.session["stop_energy_wh"] = energy
        self.session["stop_frame"] = OcppCall(call.unique_id, call.action, payload).validate().to_frame()
        self._save()
        threading.Thread(target=self._run_stop, daemon=True).start()

    def reset(self) -> dict[str, Any]:
        with self.lock:
            if self.state in ("authorizing", "stopping", "charging"):
                return {"ok": False, "error": f"not while {self.state}"}
            self.state = "preparing" if self.ev.plugged else "available"
            self.session, self.message = None, ""
            return {"ok": True}

    def settings(self, body: dict[str, Any]) -> dict[str, Any]:
        with self.lock:
            if self.state not in ("available", "preparing", "done", "error"):
                return {"ok": False, "error": "change settings between sessions"}
            mode = body.get("mode", self.mode)
            if mode not in (SECURE, LEGACY):
                return {"ok": False, "error": "mode must be secure or legacy"}
            url = str(body.get("legacy_url", self.legacy_url)).strip().rstrip("/")
            parsed = urlsplit(url)
            if parsed.scheme != "ws" or not parsed.hostname or parsed.path not in ("", "/"):
                return {"ok": False, "error": "legacy URL must look like ws://host:port"}
            changed = mode != self.mode or url != self.legacy_url
            self.mode, self.legacy_url = mode, url
            self.link = {"status": "unknown", "detail": "settings changed"}
            self._event(
                f"profile: {'SecureCharge retrofit' if mode == SECURE else 'legacy firmware'}"
                + ("" if mode == SECURE else f" -> {url}")
            )
            self._save()
        if changed:
            threading.Thread(target=self.boot, daemon=True).start()
        return {"ok": True}

    def boot(self) -> None:
        payload = {"chargePointVendor": "SecureCharge", "chargePointModel": "DC50-Showcase"}
        self._exchange(OcppCall(uid("boot"), "BootNotification", payload).validate(), self.mode, give_up=20)

    def _run_start(self) -> None:
        session = self.session
        reply = self._exchange(OcppCall.from_frame(session["start_frame"]).validate(), session["mode"])
        with self.lock:
            if reply and reply[0] == 3 and isinstance(reply[2].get("transactionId"), int):
                session["transaction_id"] = reply[2]["transactionId"]
                self.state, self._last_tick, self._last_meter = "charging", time.monotonic(), time.monotonic()
                self._save()
                ok, txid = True, reply[2]["transactionId"]
            else:
                self.state, self.session = "error", None
                self.message = "Operator refused the session: " + (describe(reply) if reply else "no answer")
                ok, txid = False, None
        self._report(session, "started" if ok else "start_failed", txid)

    def _run_stop(self) -> None:
        session = self.session
        energy = int(session["stop_energy_wh"])
        meter_stop = session["meter_start"] + energy
        reply = self._exchange(OcppCall.from_frame(session["stop_frame"]).validate(), session["mode"])
        with self.lock:
            if reply and reply[0] == 3:
                self.meter_wh = meter_stop
                cost = price_for(energy)
                self.receipt = {
                    "transaction_id": session["transaction_id"],
                    "energy_wh": energy,
                    "cost_paise": cost,
                    "gst_paise": with_gst(cost) - cost,
                    "total_paise": with_gst(cost),
                    "meter_start": session["meter_start"],
                    "meter_stop": meter_stop,
                    "mode": session["mode"],
                    "source": session.get("source"),
                    "id_tag": session.get("id_tag"),
                    "order": session.get("order"),
                    "limit_paise": session.get("limit_paise"),
                    "soc_start": session.get("soc_start"),
                    "soc_end": round(self.ev.soc * 100, 1),
                    "reason": session.get("stop_note") or session.get("stop_reason", "Local"),
                    "finished": time.strftime("%d %b %Y, %H:%M"),
                }
                self.state, self.session, ok = "done", None, True
            else:
                self.state, ok = "error", False
                self.message = "Operator did not confirm the stop: " + (describe(reply) if reply else "no answer")
            self._save()
        self._report(session, "finished" if ok else "stop_failed", session.get("transaction_id"), energy)

    def _report(self, session: dict[str, Any], event: str, txid: int | None, energy: int | None = None) -> None:
        if session.get("order"):
            with self.lock:
                self.results.append(
                    {
                        "order": session["order"],
                        "event": event,
                        "transaction_id": txid,
                        "mode": session["mode"],
                        "energy_wh": energy,
                    }
                )

    # ------------------------------------------------------------------ the meter (simulation loop)
    def tick_forever(self) -> None:
        while True:
            time.sleep(0.25)
            with self.lock:
                if self.state != "charging" or not self.session:
                    continue
                now = time.monotonic()
                dt, self._last_tick = now - self._last_tick, now
                self.power_kw = self.ev.accept_kw()
                wh = self.power_kw * 1000 * dt * SPEEDUP / 3600
                self.session["energy_wh"] += wh
                self.session["virtual_seconds"] += dt * SPEEDUP
                self.ev.soc = min(self.ev.soc + wh / self.ev.spec["capacity_wh"], 1.0)
                limit = self.session.get("limit_paise")
                if self.ev.soc >= self.ev.target:
                    self._begin_stop("Other", f"Battery reached the {self.ev.target * 100:.0f} % target.")
                elif limit and with_gst(price_for(int(self.session["energy_wh"]) + 60)) >= limit:
                    self._begin_stop("Other", "Prepaid amount used up.")
                elif now - self._last_meter >= METER_INTERVAL and not self._meter_busy:
                    self._last_meter, self._meter_busy = now, True
                    threading.Thread(target=self._send_meter, args=(dict(self.session),), daemon=True).start()

    def _send_meter(self, session: dict[str, Any]) -> None:
        def sample(value: str, measurand: str, unit: str) -> dict[str, str]:
            return {"value": value, "measurand": measurand, "unit": unit, "context": "Sample.Periodic"}

        try:
            payload = {
                "connectorId": 1,
                "transactionId": session["transaction_id"],
                "meterValue": [
                    {
                        "timestamp": iso_timestamp(int(time.time())),
                        "sampledValue": [
                            sample(
                                str(session["meter_start"] + int(session["energy_wh"])),
                                "Energy.Active.Import.Register",
                                "Wh",
                            ),
                            sample(f"{self.power_kw:.1f}", "Power.Active.Import", "kW"),
                            sample(f"{self.ev.soc * 100:.0f}", "SoC", "Percent"),
                        ],
                    }
                ],
            }
            self._exchange(OcppCall(uid("meter"), "MeterValues", payload).validate(), session["mode"], 0, quiet=True)
        finally:
            self._meter_busy = False

    # ------------------------------------------------------------------ OCPP transport
    def _exchange(self, call: OcppCall, mode: str, give_up: float | None = None, quiet: bool = False) -> list | None:
        """Send one CALL; retry the SAME request after failures until give_up seconds have passed."""
        if mode == SECURE:
            url, wire, limit = f"{self.gateway_url}/{CP}", json.dumps(call.to_frame()), 600
        else:
            url, wire, limit = f"{self.legacy_url}/{CP}", add_legacy_integrity(call).to_bytes().decode(), 60
        limit = limit if give_up is None else give_up
        first = time.monotonic()
        if not quiet:
            with self.lock:
                self._event(f"-> {describe(call.to_frame())}")
        while True:
            try:
                with ws_connect(url, subprotocols=["ocpp1.6"]) as conn:
                    conn.send(wire)
                    if not quiet:
                        with self.lock:
                            if self.waiting_since is None:
                                self.waiting_since = time.monotonic()
                    while True:
                        reply = json.loads(conn.recv(timeout=30))
                        if isinstance(reply, list) and len(reply) >= 3 and reply[1] == call.unique_id:
                            break
                with self.lock:
                    if not quiet:
                        self.waiting_since = None
                        self._event(f"<- {describe(reply)}")
                    self.link = {"status": "online", "detail": "operator answered"}
                return reply
            except (OSError, TimeoutError, ConnectionClosed, InvalidHandshake, InvalidURI, ValueError) as exc:
                with self.lock:
                    if not quiet and self.waiting_since is None:
                        self.waiting_since = time.monotonic()
                    detail = (
                        "operator unreachable: request held in the gateway's custody journal"
                        if mode == SECURE
                        else f"operator unreachable ({type(exc).__name__}); legacy firmware has no custody journal"
                    )
                    self.link = {"status": "offline", "detail": detail}
                if time.monotonic() - first >= limit:
                    break
                time.sleep(1.5)
        with self.lock:
            if not quiet:
                self.waiting_since = None
                self._event(f"gave up: {call.action}")
        return None

    # ------------------------------------------------------------------ operator command channel
    def _verify(self, command: dict[str, Any]) -> str | None:
        """None if the operator's command is authentic and fresh, else the reason to refuse it."""
        if not self.keys:
            return None  # no charger key on this host (local testing only)
        body = {k: v for k, v in command.items() if k != "tag"}
        key = self.keys.get(str(command.get("kid")))
        if key is None or not isinstance(command.get("tag"), str):
            return "UNKNOWN_KEY"
        try:
            authentic = verify_hmac_sha3_256(key, canonical_json(body), command["tag"])
        except (ValueError, TypeError):
            authentic = False
        if not authentic:
            return "BAD_TAG"
        if abs(time.time() - float(command.get("ts", 0))) > 60:
            return "EXPIRED"
        if command.get("uid") in self.seen_commands:
            return "REPLAY"
        self.seen_commands[command["uid"]] = time.time()
        return None

    def _execute(self, command: dict[str, Any]) -> dict[str, Any]:
        refusal = self._verify(command)
        action, payload = command.get("action"), command.get("payload") or {}
        if refusal:
            with self.lock:
                self._event(f"refused operator command {action}: {refusal}")
            return {"uid": command.get("uid"), "status": "Rejected", "reason": refusal}
        with self.lock:
            self._event(f"operator {action}" + (" (HMAC-SHA3-256 verified)" if self.keys else " (unauthenticated)"))
        if action == "RemoteStartTransaction":
            result = self.start(
                id_tag=str(payload.get("idTag", "APP")),
                source="app",
                limit_paise=command.get("limit_paise"),
                order=command.get("order"),
            )
        elif action == "RemoteStopTransaction":
            current = (self.session or {}).get("transaction_id")
            if current is not None and current == payload.get("transactionId"):
                result = self.stop("Remote", "Stopped from the app.")
            else:
                result = {"ok": False, "error": "unknown transaction"}
        else:
            result = {"ok": False, "error": "unsupported command"}
        status = "Accepted" if result.get("ok") else "Rejected"
        return {
            "uid": command.get("uid"),
            "order": command.get("order"),
            "status": status,
            "reason": result.get("error"),
        }

    def sync_forever(self) -> None:
        """Report status to the operator once a second and run any command it queued."""
        outbox: list[dict[str, Any]] = []
        while True:
            time.sleep(1.0)
            ip = self._operator_ip()
            if not ip:
                self.operator["reachable"] = False
                continue
            with self.lock:
                status = self.snapshot()
                outbox.extend(self.results)
                self.results = []
            port = urlsplit(self.operator_url).port or 8503
            request = urllib.request.Request(
                f"http://{ip}:{port}/api/charger/{CP}/sync",
                data=json.dumps({"status": status, "results": outbox}).encode(),
                headers={"Content-Type": "application/json"},
            )
            try:
                with urllib.request.urlopen(request, timeout=3) as response:
                    answer = json.loads(response.read())
                self.operator["reachable"], outbox = True, []
            except (OSError, ValueError):
                self.operator["reachable"] = False
                continue
            for command in answer.get("commands", []):
                outcome = self._execute(command)
                with self.lock:
                    self.results.append({"command": outcome})


class KioskHandler(JsonHandler):
    PAGE = "kiosk.html"
    PAGES = {"/ev": "ev.html"}
    GET_ROUTES = {"/api/state": lambda app: app.snapshot()}
    POST_ROUTES = {
        "/api/start": lambda app, body: app.start(),
        "/api/stop": lambda app, body: app.stop("Local", "Stopped at the charger."),
        "/api/reset": lambda app, body: app.reset(),
        "/api/settings": lambda app, body: app.settings(body),
        "/api/ev": lambda app, body: app.vehicle(body),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="SecureCharge showcase charger controller and screen")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=KIOSK_PORT)
    parser.add_argument("--gateway-url", default="ws://127.0.0.1:9001")
    parser.add_argument("--legacy-url", default="ws://vedant-book6.local:9100")
    parser.add_argument("--operator-url", default="http://vedant-book6.local:8503")
    parser.add_argument("--keys", type=Path, default=None, help="charger key file, to authenticate operator commands")
    parser.add_argument("--state", type=Path, default=Path("state/kiosk.json"))
    parser.add_argument("--mode", choices=[SECURE, LEGACY], default=SECURE)
    args = parser.parse_args()
    app = Kiosk(args.gateway_url, args.legacy_url, args.operator_url, args.keys, args.state, args.mode)
    server = ThreadingHTTPServer((args.host, args.port), KioskHandler)
    server.daemon_threads = True
    server.app = app
    resume = {"start": app._run_start, "stop": app._run_stop}.get(app._resume)
    for target in (app.tick_forever, app.sync_forever, app.boot, *([resume] if resume else [])):
        threading.Thread(target=target, daemon=True).start()
    auth = "authenticated" if app.keys else "NOT authenticated (no key file)"
    print(
        f"Charger on http://{args.host}:{args.port} (EV simulator: /ev); operator {args.operator_url}; commands {auth}"
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
