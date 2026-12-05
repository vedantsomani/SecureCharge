# Showcase: a working charging network, its operator and an attacker

A Raspberry Pi charger, an operator laptop, an attacker laptop and two phones on one hotspot. The
audience sees what a real charging network does (plug in, scan, pay, charge, invoice), then the same
attacks succeed against a legacy MD5 operator and fail against SecureCharge.

```text
  PHONE A - charger touchscreen        PHONE B - driver's phone            LAPTOP 2 - ATTACKER
  http://<pi>:8080                      scans the QR -> driver app,         red-team console :8666
  (EV simulator: http://<pi>:8080/ev)   DemoPay checkout, invoice           relay :9200 on the network path
          |                                      |                                   |
  RASPBERRY PI - CHARGER                         v                                   v
  charger controller :8080 -- OCPP 1.6 --> LAPTOP 1 - OPERATOR
   - EV + meter simulation                  SecureCharge CSMS :9000 (mutual TLS + SC2 HMAC-SHA3-256)
   - legacy firmware: ws:// + MD5 -------->  legacy CSMS :9100 (vulnerable model)
   - retrofit: gateway :9001 + custody      payments + driver app :8503 (DemoPay, simulated money)
     journal -> mTLS + SC2 ---------------> operator console :8502, research dashboard :8501
   - polls the operator for signed RemoteStart / RemoteStop commands (HMAC-SHA3-256)
```

| Machine | Runs | Open |
|---|---|---|
| Raspberry Pi (charger) | `securecharge-gateway` and `securecharge-kiosk` services, start on boot | Phone A: `http://<pi-ip>:8080`; EV simulator `http://<pi-ip>:8080/ev` on a laptop tab or tablet |
| Laptop 1 (operator) | `scripts\showcase.ps1 server`: two CSMSs, payments + driver app, two consoles | operator console `http://localhost:8502`, dashboard `http://localhost:8501` |
| Laptop 2 (attacker) | `START-ATTACKER.bat` from `dist\SecureCharge-attacker-kit.zip` | red-team console `http://127.0.0.1:8666` |
| Phone B (driver) | nothing to install | scan the QR code on the charger screen |

**Only one laptop and one phone?** Run `scripts\showcase.ps1 server -Solo -Fresh`: the laptop also runs
the attacker and shows the charger screen and EV simulator, and the phone is the driver's phone. Read
"Phone A" as the charger window, "Laptop 2" as the red-team tab, and use relay address
`ws://vedant-book6.local:9200`. Details: [HOW_TO_RUN.md](../HOW_TO_RUN.md) section 0.

## What is real-world about it

| Real charging network | Here |
|---|---|
| Charger boots and registers | `BootNotification` on start and on every firmware-profile change |
| Car plugged in, charger becomes "Preparing" | EV simulator: three vehicles, battery size, state of charge, target, plug and unplug |
| Car limits the power and tapers when full | Power follows the car's limit and falls off above 80 % |
| RFID card (postpaid) or app payment (prepaid) | **Tap RFID card**, or **scan the QR code** and pay in the driver app |
| Pre-authorisation hold, capture, refund | DemoPay holds the amount, the bill is read from the CSMS ledger, 18 % GST added, the rest released |
| Remote start and stop from the operator | `RemoteStartTransaction` / `RemoteStopTransaction`, signed with HMAC-SHA3-256 under the charger key and verified by the Pi |
| Meter readings during the session | `MeterValues` every 4 s (energy, power, state of charge) through the same path as the billing messages |
| Session ends: driver, prepaid limit, battery target, cable pulled | `Local`, `Remote`, `Other` (target or prepaid used) and `EVDisconnected` stop reasons |
| Tax invoice | Driver app invoice: energy, charge, GST, total, hold, released amount, payment reference |
| Outage handling | SecureCharge gateway keeps requests in a custody journal; legacy firmware has none |

## Tonight

1. **Attacker laptop.** `powershell -ExecutionPolicy Bypass -File scripts\showcase.ps1 attacker-kit`, copy
   `dist\SecureCharge-attacker-kit.zip` to laptop 2, unzip, run `START-ATTACKER.bat` once while it has
   internet (Python 3.11+; allow Python on the network when Windows asks). Close it.
2. Optional: `ssh-keygen -R vedant.local` on laptop 1; `passwd` on the Pi.

## Before the audience arrives (10 minutes)

1. Hotspot "S24 2" on, Pi powered, both laptops joined.
2. **Laptop 1:** `powershell -ExecutionPolicy Bypass -File scripts\showcase.ps1 stop` (closes leftovers from
   rehearsals), then `powershell -ExecutionPolicy Bypass -File scripts\showcase.ps1 server -Fresh`.
   Five windows open and the operator console starts empty. The last lines print the charger-screen,
   EV-simulator and driver-app addresses.
3. **Phone A** (charger screen): open the charger-screen address, full screen, portrait.
4. **EV simulator** (`/ev`): open on laptop 1 in a second browser window, or on a tablet.
5. **Laptop 2:** run `START-ATTACKER.bat`; note the relay address it prints.
6. EV simulator: choose a vehicle, battery on arrival about 20 %, target 80 %, cable **unplugged**.
7. Charger gear (top right): **SecureCharge retrofit**, legacy address `ws://vedant-book6.local:9100`.

## The demonstration

### Act 0 - A real charging session, end to end (3 min)

| Do | Show and say |
|---|---|
| EV simulator: **Plug in the cable** | Charger screen: the car, its battery and range, "How would you like to pay?" |
| Phone B: scan the QR code on Phone A | The operator's driver app opens: charger status, tariff with GST, amount chips and an estimate in kWh and battery %. |
| Phone B: choose INR 200, **Pay with DemoPay**, **Approve hold** | "A real operator pre-authorises, then captures only what you use. DemoPay is our simulated wallet: no card or UPI details, no real money." |
| Watch Phone A and the EV simulator | The operator sends a signed RemoteStartTransaction; the charger log shows it verified with HMAC-SHA3-256; charging starts. Power follows the car and tapers above 80 %. Phone B shows live kWh, cost and prepaid remaining. |
| Phone B: **Stop charging** (or let the prepaid amount or the battery target stop it) | Phone B shows the tax invoice: energy, GST, total, hold released. Operator console: the payment is captured from the SecureCharge ledger. |

### Act 1 - The same charger on legacy firmware (1 min)

| Do | Show and say |
|---|---|
| Charger gear: **Legacy firmware**, address `ws://vedant-book6.local:9100` | Footer turns red: MD5 checksum, unencrypted ws://. |
| Tap card, charge about 12 kWh, Stop | Receipt and the legacy column agree. "This is where most retrofits start." |

### Act 2 - An attacker on the network (4 min)

| Do | Show and say |
|---|---|
| Charger gear: address = the attacker's relay `ws://<attacker-ip>:9200` | "We simulate a rogue access point or compromised router." |
| Laptop 2: **Rewrite the bill in transit** on | |
| Pay by QR on Phone B (INR 200), let it charge until the prepaid amount is used | The attacker console shows every message in clear text: the card or app ID (EXPOSED), the live MeterValues, and **TAMPERED meterStop, MD5 recomputed**. Phone B's invoice: the operator captured **INR 1.42** and warns that the bill was changed on the way. Operator console: **Revenue lost to tampering**. |
| Laptop 2: **Ghost charging session -> legacy** | A 40 kWh session that never happened is billed to the sniffed card: INR 480.00, COMPROMISED. |
| Laptop 2: **MD5 collision -> legacy** | The edited meter record is refused by the MD5 seal; the published-collision twin is accepted: INR 1.20 instead of INR 150.00. "MD5 collisions defeat the integrity check itself. No new collision was computed." |

### Act 3 - The SecureCharge retrofit (3 min)

| Do | Show and say |
|---|---|
| Charger gear: **SecureCharge retrofit** | Footer turns green. The charger's OCPP messages are unchanged; the gateway beside it adds the SC2 tag. |
| Pay by QR again and charge | The invoice matches the charger exactly; "authenticated end to end with HMAC-SHA3-256". |
| Laptop 2: both attacks -> **SecureCharge** | BLOCKED at the TLS handshake: no charger certificate. |
| Laptop 2: tick **stolen TLS certificate**, attack again | Still BLOCKED: unsigned messages refused, forged tags get **BAD_TAG**. "A certificate is not the key; a collision does not help against a keyed MAC." |

### Act 4 - Outage: nothing lost, nothing invented (2 min)

| Do | Show and say |
|---|---|
| Start a session (secure mode) | |
| Laptop 1: close the **SecureCharge CSMS** window, then stop charging | Phone A: amber "Operator offline. Your session is safe..." The gateway holds the request in its custody journal. |
| Laptop 1: `powershell -ExecutionPolicy Bypass -File scripts\showcase.ps1 backend` | The held request is delivered, the receipt appears and **exactly one** bill lands; an app payment then settles normally. |

Then the research dashboard (`http://localhost:8501`): **Targeted collision**, **Crypto core** (why
SHA-3 over SHA-256: length extension) and **OCPP compatibility**.

## Honest framing (say it if asked)

- The meter and the vehicle are simulated (accelerated 60x); there is no real car or energy meter.
- DemoPay is a fictional wallet: no bank, card, UPI or real money is involved.
- Remote start and stop travel on a showcase command channel (the charger polls the operator) rather
  than over the OCPP WebSocket; they are authenticated with HMAC-SHA3-256 under the charger key. SC2
  itself covers charger-to-CSMS requests and the CSMS replies.
- The attacker's network position is simulated by pointing the charger at the relay; everything after
  that point is real traffic. The legacy CSMS is our model of legacy behaviour, not a vendor product.
- The "stolen certificate" is a copy of the lab certificate placed in the attacker kit on purpose.

## If something goes wrong

| Symptom | Fix |
|---|---|
| Phone cannot open `vedant.local` | Use the IP addresses printed by `server`: Android rarely resolves `.local` names |
| The QR area says "App payments unavailable" | The payments window on laptop 1 is closed: run `showcase.ps1 server` again (it only starts what is missing) |
| "Pay" is greyed out in the driver app | Plug the car in (EV simulator) and make sure the charger shows "How would you like to pay?" |
| Charger shows "Operator unreachable" in legacy mode | The legacy CSMS window is closed, or the gear address is wrong; through the attacker, is the red-team console running? |
| Secure mode waits with the amber banner | The SecureCharge CSMS window is closed: `showcase.ps1 backend` |
| Attacker console cannot reach the CSMSs | `START-ATTACKER.bat --legacy ws://<laptop-1 IP>:9100 --secure wss://<laptop-1 IP>:9000` |
| Relay never shows "VICTIM CONNECTED" | Laptop 2's firewall blocked port 9200, or the gear address is wrong |
| "Session not started: REFUSED: INVALID_MESSAGE" | The operator still has an open session on connector 1 (for example the CSMS windows were closed mid-session and the databases were reset). With the charger idle, run `showcase.ps1 stop`, then `server -Fresh`. Never use `-Fresh` while a session is running |
| `EXPIRED` or `FUTURE_TIMESTAMP` | The Pi clock is not synchronized; the hotspot needs mobile data |

## How it was set up (and how to redo it)

- `scripts\showcase.ps1 provision` issues the charger key and a 30-day lab CA for `vedant-book6.local`,
  copies only the charger key, CA certificate and gateway certificate to the Pi and runs
  `deploy/pi/showcase-gateway.sh` (backs up `/etc/securecharge`, installs the gateway in gateway mode and
  the `securecharge-kiosk` service, self-tests against the laptop). You type the Pi password.
- The showcase programs live in `showcase/`: `charger_kiosk.py` (charger + EV simulation, Pi),
  `legacy_csms.py`, `payments.py` (driver app and DemoPay), `operator_console.py` (laptop 1) and
  `attacker_console.py` (laptop 2). They are outside the hashed research sources, so they never
  invalidate the recorded evidence.
- QR codes need the small `segno` package; `server` installs it into `.venv` if it is missing.
- To return the Pi to standalone mode afterwards (not tested): `cd ~/securecharge && sudo bash
  deploy/pi/install.sh --renew-certs`, then `sudo systemctl disable --now securecharge-kiosk`.
