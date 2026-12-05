"""Operator console for the showcase: the legacy CSMS and the SecureCharge CSMS side by side.

    streamlit run showcase/operator_console.py --server.port 8502

Reads both CSMS databases read-only and refreshes every two seconds. Database paths come from
SC_LEGACY_DB and SC_SECURE_DB (defaults: state/showcase-legacy.sqlite, state/showcase-backend.sqlite).
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from showcase.common import read_ro  # noqa: E402

LEGACY_DB = Path(os.environ.get("SC_LEGACY_DB", ROOT / "state" / "showcase-legacy.sqlite"))
SECURE_DB = Path(os.environ.get("SC_SECURE_DB", ROOT / "state" / "showcase-backend.sqlite"))
PAYMENTS_DB = Path(os.environ.get("SC_PAYMENTS_DB", ROOT / "state" / "showcase-payments.sqlite"))
ROUTINE = "accepted = 1 AND detail LIKE '%no billing effect%'"  # MeterValues, BootNotification, Heartbeat

st.set_page_config(
    page_title="Operator console - SecureCharge showcase", page_icon=":material/ev_station:", layout="wide"
)
st.markdown(
    """<style>
    .block-container { padding-top: 1.6rem; max-width: 1500px; }
    .sys { border-radius: 14px; padding: 14px 18px; margin-bottom: 10px; }
    .sys h3 { margin: 0; font-size: 1.15rem; letter-spacing: .5px; }
    .sys p { margin: 2px 0 0; font-size: .85rem; opacity: .85; }
    .legacy { background: rgba(239,68,68,.12); border: 1px solid rgba(239,68,68,.45); }
    .secure { background: rgba(34,197,94,.12); border: 1px solid rgba(34,197,94,.45); }
    .pay { background: rgba(99,102,241,.12); border: 1px solid rgba(99,102,241,.45); margin-top: 18px; }
    </style>""",
    unsafe_allow_html=True,
)
st.title("Charging operator console")
st.caption(
    "One charger (Raspberry Pi), one attacker laptop, two operator back-ends. "
    "The legacy CSMS trusts an unkeyed MD5 checksum; the SecureCharge CSMS demands mutual TLS and an HMAC-SHA3-256 tag."
)


def inr(paise: int) -> str:
    return f"₹{paise / 100:,.2f}"


def column(db: Path, title: str, subtitle: str, css: str) -> None:
    st.markdown(f'<div class="sys {css}"><h3>{title}</h3><p>{subtitle}</p></div>', unsafe_allow_html=True)
    if not db.exists():
        st.info(f"Waiting for {db.name}: start this CSMS first.")
        return
    totals = read_ro(db, "SELECT COUNT(*) AS n, COALESCE(SUM(amount_paise), 0) AS paise FROM ledger")
    counts = {
        row["kind"]: row["n"]
        for row in read_ro(
            db,
            f"SELECT CASE WHEN {ROUTINE} THEN 'routine' WHEN accepted = 1 THEN 'accepted' ELSE 'refused' END AS kind, "
            "COUNT(*) AS n FROM audit_log GROUP BY kind",
        )
    }
    a, b, c, d = st.columns(4)
    a.metric("Bills", totals[0]["n"] if totals else 0)
    b.metric("Revenue billed", inr(totals[0]["paise"] if totals else 0))
    c.metric(
        "Accepted", counts.get("accepted", 0), help=f"plus {counts.get('routine', 0)} meter readings and boot messages"
    )
    d.metric("Refused", counts.get("refused", 0))

    bills = read_ro(
        db,
        "SELECT recorded_at, transaction_id, charge_point_id, energy_wh, amount_paise FROM ledger ORDER BY id DESC LIMIT 8",
    )
    st.markdown("**Latest bills**")
    if bills:
        st.dataframe(
            pd.DataFrame(
                [
                    {
                        "time": time.strftime("%H:%M:%S", time.localtime(r["recorded_at"])),
                        "session": r["transaction_id"],
                        "energy (kWh)": f"{r['energy_wh'] / 1000:.2f}",
                        "billed": inr(r["amount_paise"]),
                    }
                    for r in bills
                ]
            ),
            hide_index=True,
            width="stretch",
        )
    else:
        st.caption("No bills yet.")

    decisions = read_ro(
        db, f"SELECT at, accepted, reason, detail FROM audit_log WHERE NOT ({ROUTINE}) ORDER BY id DESC LIMIT 10"
    )
    st.markdown("**Latest decisions**")
    if decisions:
        st.dataframe(
            pd.DataFrame(
                [
                    {
                        "time": time.strftime("%H:%M:%S", time.localtime(r["at"])),
                        "result": ("✅ " if r["accepted"] else "⛔ ") + r["reason"],
                        "detail": r["detail"],
                    }
                    for r in decisions
                ]
            ),
            hide_index=True,
            width="stretch",
            column_config={"detail": st.column_config.TextColumn(width="large")},
        )
    else:
        st.caption("No messages yet.")


def payments() -> None:
    st.markdown(
        '<div class="sys pay"><h3>PAYMENTS · DemoPay (simulated)</h3><p>QR code on the charger → driver app → hold '
        "→ signed RemoteStartTransaction → bill from the CSMS ledger + 18 % GST captured → rest released</p></div>",
        unsafe_allow_html=True,
    )
    orders = read_ro(PAYMENTS_DB, "SELECT * FROM orders ORDER BY created DESC LIMIT 8")
    if not orders:
        st.caption("No app payments yet. Scan the QR code on the charger screen.")
        return
    captured = sum(o["captured_paise"] or 0 for o in orders)
    lost = sum(
        o["charger_energy_wh"] * 12 // 10 - (o["billed_paise"] or 0)
        for o in orders
        if o["status"] == "settled"
        and o["charger_energy_wh"]
        and (o["billed_energy_wh"] or 0) < o["charger_energy_wh"] * 0.5
    )
    a, b, c = st.columns(3)
    a.metric("Payments", len(orders))
    b.metric("Captured (incl. GST)", inr(captured))
    c.metric("Revenue lost to tampering", inr(max(lost, 0)))
    st.dataframe(
        pd.DataFrame(
            [
                {
                    "time": time.strftime("%H:%M:%S", time.localtime(o["created"])),
                    "order": o["id"],
                    "status": o["status"],
                    "path": {"secure": "SecureCharge", "legacy": "legacy"}.get(o["mode"] or "", "-"),
                    "session": o["transaction_id"] if o["transaction_id"] is not None else "-",
                    "hold": inr(o["amount_paise"]),
                    "charger kWh": f"{o['charger_energy_wh'] / 1000:.2f}" if o["charger_energy_wh"] else "-",
                    "billed kWh": f"{o['billed_energy_wh'] / 1000:.2f}" if o["billed_energy_wh"] is not None else "-",
                    "captured": inr(o["captured_paise"]) if o["captured_paise"] is not None else "-",
                    "released": inr(o["released_paise"]) if o["released_paise"] is not None else "-",
                    "note": o["note"] or "",
                }
                for o in orders
            ]
        ),
        hide_index=True,
        width="stretch",
    )


@st.fragment(run_every=2)
def live() -> None:
    left, right = st.columns(2, gap="large")
    with left:
        column(
            LEGACY_DB,
            "LEGACY CSMS",
            "OCPP 1.6 over plain ws:// · MD5 vendor checksum · no charger authentication · port 9100",
            "legacy",
        )
    with right:
        column(
            SECURE_DB,
            "SECURECHARGE CSMS",
            "SC2 retrofit · HMAC-SHA3-256 tag · nonce replay store · mutual TLS · port 9000",
            "secure",
        )
    payments()
    st.caption(
        f"Refreshed {time.strftime('%H:%M:%S')}. Connections refused during the TLS handshake (no charger certificate) "
        "never reach the CSMS application, so they appear on the attacker's console only."
    )


live()
