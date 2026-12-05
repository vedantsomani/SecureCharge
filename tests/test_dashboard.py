"""Exercise actual Streamlit rendering and interactions, not just server boot."""

from streamlit.testing.v1 import AppTest
from pathlib import Path
from securecharge.backend import Mode
from securecharge.scenarios import Attack

APP = Path(__file__).resolve().parent.parent / "dashboard.py"


def test_dashboard_default_and_migration_mode_render():
    app = AppTest.from_file(APP, default_timeout=30).run()
    assert not app.exception
    assert len(app.tabs) == 10
    app.sidebar.radio[0].set_value(Mode.MONITOR).run()
    assert not app.exception


def test_dashboard_collision_scenario_and_checksum_selector():
    app = AppTest.from_file(APP, default_timeout=30).run()
    app.sidebar.selectbox[0].set_value("sha256").run()
    next(box for box in app.selectbox if box.label == "Scenario").set_value(Attack.TAMPER_RECOMPUTE_MD5).run()
    assert not app.exception


def test_dashboard_live_tab_reads_running_backend(tmp_path, monkeypatch):
    from securecharge.storage import Store
    from securecharge.verdict import Layer, Reason, Verdict

    db = tmp_path / "backend.sqlite"
    store = Store(db)
    store.log(Verdict(Layer.BACKEND, Reason.ACCEPTED, "ok"), at=1_790_000_000, charge_point_id="CP-01")
    store.log(Verdict(Layer.BACKEND, Reason.REPLAY, "nonce reused"), at=1_790_000_001, charge_point_id="CP-01")
    store.close()
    monkeypatch.setenv("SECURECHARGE_LIVE_DB", str(db))
    app = AppTest.from_file(APP, default_timeout=30).run()
    assert not app.exception
    metrics = {metric.label: metric.value for metric in app.metric}
    assert metrics["Accepted messages"] == "1" and metrics["Rejected messages"] == "1"


def test_dashboard_targeted_and_crypto_interactions():
    app = AppTest.from_file(APP, default_timeout=60).run()
    assert not app.exception
    next(n for n in app.number_input if n.label.startswith("Substituted energy")).set_value(2.0).run()
    assert not app.exception
    metrics = {metric.label: metric.value for metric in app.metric}
    assert metrics["MD5 of the two records"] == "EQUAL" and metrics["Substituted bill"] == "₹24.00"
    next(box for box in app.selectbox if box.label == "Inspect one extension").set_value("sha3_256").run()
    assert not app.exception
    assert any("rejected" in s.value for s in app.success)
