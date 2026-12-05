import asyncio
import re
from pathlib import Path
import pytest
from websockets.asyncio.server import serve
from securecharge.backend import SecureCsms
from securecharge.blackbox import BlackBox
from securecharge.cli import build_parser
from securecharge.gateway import MigrationGateway
from securecharge.indicator import GpioIndicator, Indicator, from_spec, parse_spec
from securecharge.keys import Keyring
from securecharge.network import backend_handler, resilient_gateway_handler
from securecharge.pki import create_lab_pki
from securecharge.resilience import Forwarder
from securecharge.selftest import run_selftest
from securecharge.storage import Store

ROOT = Path(__file__).resolve().parent.parent


class FakeLed:
    def __init__(self, pin, log=None, fail=False):
        self.pin, self.log, self.fail = pin, log if log is not None else [], fail

    def __getattr__(self, action):
        def call(**kwargs):
            if self.fail:
                raise OSError("GPIO busy")
            self.log.append((self.pin, action))

        return call


class RecordingIndicator(Indicator):
    def __init__(self):
        self.verdicts, self.waits = [], []

    def verdict(self, accepted):
        self.verdicts.append(accepted)

    def waiting(self, active):
        self.waits.append(active)


def test_indicator_spec_parsing():
    assert parse_spec("ok=17, alert=27,wait=22") == {"ok": 17, "alert": 27, "wait": 22}
    assert parse_spec("") == {} and type(from_spec("")) is Indicator
    for bad in ("ok=17,alert=17", "ok=40", "ok", "red=17", "ok=17,ok=18", "ok=x"):
        with pytest.raises(ValueError):
            parse_spec(bad)


def test_gpio_indicator_drives_leds_and_survives_faults():
    log = []
    lights = GpioIndicator({"ok": 17, "alert": 27, "wait": 22}, lambda pin: FakeLed(pin, log))
    lights.verdict(True)
    lights.verdict(False)
    lights.waiting(True)
    lights.waiting(False)
    lights.close()
    assert log[:4] == [(17, "blink"), (27, "blink"), (22, "on"), (22, "off")]
    assert {(pin, "close") for pin in (17, 27, 22)} <= set(log)
    broken = GpioIndicator({"ok": 17}, lambda pin: FakeLed(pin, fail=True))
    broken.verdict(True)  # logged, not raised: a failed light must not stop billing


def test_selftest_passes_against_running_services(tmp_path):
    ring = Keyring.generate("cp-01-v1", "CP-01")
    lights = RecordingIndicator()

    async def scenario(probe_ring):
        store = Store(tmp_path / f"backend-{id(probe_ring)}.sqlite")
        journal = BlackBox(tmp_path / f"blackbox-{id(probe_ring)}.sqlite", ring)
        try:
            async with serve(
                backend_handler(SecureCsms(ring, store), lights), "127.0.0.1", 0, subprotocols=["securecharge.sc2"]
            ) as csms:
                backend = f"ws://127.0.0.1:{csms.sockets[0].getsockname()[1]}"
                forwarder = Forwarder(journal, MigrationGateway(ring), backend, indicator=lights)
                worker = asyncio.create_task(forwarder.run())
                try:
                    async with serve(
                        resilient_gateway_handler(forwarder, indicator=lights),
                        "127.0.0.1",
                        0,
                        subprotocols=["ocpp1.6"],
                    ) as gw:
                        gateway = f"ws://127.0.0.1:{gw.sockets[0].getsockname()[1]}"
                        return await run_selftest(keyring=probe_ring, backend=backend, gateway=gateway), store
                finally:
                    worker.cancel()
        finally:
            journal.close()

    report, store = asyncio.run(scenario(ring))
    assert report["passed"], report
    assert [c["check"] for c in report["checks"]] == [
        "gateway_round_trip",
        "signed_accepted",
        "replay_rejected",
        "altered_rejected",
        "unsigned_rejected",
    ]
    assert store.ledger_rows() == []  # probes never bill
    reasons = {row["reason"] for row in store.audit_rows() if not row["accepted"]}
    assert reasons == {"REPLAY", "BAD_TAG", "MISSING_SECURITY"}
    assert True in lights.verdicts and False in lights.verdicts and lights.waits[-1] is False
    store.close()

    # A probe signed with a key the backend does not hold must fail the self-test.
    report, store = asyncio.run(scenario(Keyring.generate("cp-01-v1", "CP-01")))
    store.close()
    assert not report["passed"]
    assert not next(c for c in report["checks"] if c["check"] == "signed_accepted")["passed"]


def test_lab_pki_lifetime_and_ip_hostname(tmp_path):
    from cryptography import x509

    paths = create_lab_pki(tmp_path / "pki", hostname="192.168.1.20", days=180)
    cert = x509.load_pem_x509_certificate(Path(paths["server_cert"]).read_bytes())
    ca = x509.load_pem_x509_certificate(Path(paths["ca"]).read_bytes())
    lifetime = cert.not_valid_after_utc - cert.not_valid_before_utc
    assert 180 <= lifetime.days <= 181
    assert ca.not_valid_after_utc >= cert.not_valid_after_utc
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "192.168.1.20" in [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]
    with pytest.raises(ValueError):
        create_lab_pki(tmp_path / "too-long", days=400)


def test_systemd_units_only_use_settings_the_installer_writes():
    installer = (ROOT / "deploy/pi/install.sh").read_text(encoding="utf-8")
    written = set(re.findall(r"^(SC_[A-Z_]+|SECURECHARGE_[A-Z_]+)=", installer, re.M))
    for unit in ("backend", "gateway", "dashboard"):
        text = (ROOT / f"deploy/securecharge-{unit}.service").read_text(encoding="utf-8")
        assert "EnvironmentFile=/etc/securecharge/securecharge.env" in text
        used = set(re.findall(r"\$\{(\w+)\}", text))
        assert used and used <= written, used - written
        assert "\r" not in text
    for script in (ROOT / "deploy/pi").glob("*.sh"):
        assert "\r" not in script.read_text(encoding="utf-8"), script


def test_cli_accepts_service_indicator_and_selftest_options():
    parser = build_parser()
    args = parser.parse_args(["serve", "backend", "--keys", "k.json", "--indicator="])
    assert args.indicator == ""
    args = parser.parse_args(["selftest", "--keys", "k.json", "--gateway", "ws://127.0.0.1:9001"])
    assert args.backend == "wss://localhost:9000"
    assert parser.parse_args(["lab-pki", "--out", "x", "--days", "30"]).days == 30
