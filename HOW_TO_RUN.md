# How to run SecureCharge (showcase and project)

Everything needed to start, run, stop and troubleshoot the SecureCharge showcase, plus the everyday
project commands. The click-by-click presentation script, with what to say at each step, is in
[docs/SHOWCASE.md](docs/SHOWCASE.md).

## 0. Only one laptop, one phone and the Raspberry Pi

The full setup below uses two laptops and two phones. Everything also runs on **one laptop, one phone
and the Pi 4B**. Nothing changes on the Pi. The laptop also runs the attacker, and the laptop screen
shows the charger display and the car. The phone is the hotspot and the driver's phone.

| Device | Role |
|---|---|
| Raspberry Pi 4B | The charger, unchanged: `securecharge-gateway` and `securecharge-kiosk` start at boot |
| Laptop | Operator (both CSMSs, payments, operator console, dashboard) **and** attacker (red-team console + relay), plus two narrow windows: the charger screen (served by the Pi) and the EV simulator |
| Phone | Hotspot "S24 2" with mobile data on (the Pi's clock needs it) **and** the driver's phone: scans the QR on the charger window, pays with DemoPay, shows the invoice |

**Start (about 3 minutes)**

1. Phone: hotspot on, mobile data on. Join the laptop to it. Power the Pi and wait about a minute.
2. Laptop, in the project folder:

   ```powershell
   powershell -ExecutionPolicy Bypass -File scripts\showcase.ps1 stop
   powershell -ExecutionPolicy Bypass -File scripts\showcase.ps1 server -Solo -Fresh
   ```

   Six service windows open (the usual five plus **ATTACKER - red-team console**), the browser opens
   the operator console (8502), dashboard (8501) and red-team console (8666), and two narrow app
   windows open: the **charger screen** and the **EV simulator**.
3. Arrange the screen: charger window on the left, EV simulator next to it, browser on the right
   (Ctrl+Tab between operator console and red-team console). On a projector, use **Duplicate**.
4. Starting position as usual: EV simulator 20 % battery, target 80 %, cable unplugged; charger gear
   **SecureCharge retrofit**, legacy address `ws://vedant-book6.local:9100`.

**Read the presentation script ([docs/SHOWCASE.md](docs/SHOWCASE.md)) with these swaps**

| The script says | With one laptop |
|---|---|
| Phone A (charger touchscreen) | The charger window on the laptop (click instead of tap) |
| Phone B (driver) scans the QR | Your phone scans the QR off the laptop screen |
| Laptop 2, red-team console | The red-team tab `http://127.0.0.1:8666` on the same laptop |
| Relay address `ws://<attacker-ip>:9200` | `ws://vedant-book6.local:9200` (or `ws://<laptop IP>:9200`) |
| `START-ATTACKER.bat`, attacker kit | Not needed |

Everything else (Acts 0-4, the outage act with `showcase.ps1 backend`) is the same. Stop with
`showcase.ps1 stop` (it also closes the attacker); close the two app windows by hand. If asked: the
attacker runs on the operator laptop only to save a device. It stands in for a rogue access point. The
charger really is pointed at the relay, so the Pi's traffic crosses the hotspot to port 9200 before
the relay forwards it.

| Problem | Fix |
|---|---|
| The phone will not scan the QR | Zoom the charger window (Ctrl and +) and dim reflections; or type the driver-app address that `server` prints (`http://<laptop IP>:8503/c/CP-01`) into the phone |
| The phone (as hotspot) cannot open the driver app | Rare. Open the printed driver-app address in another narrow laptop window and pay there |
| The charger or EV window did not open | Open `http://<Pi IP>:8080` and `http://<Pi IP>:8080/ev` in any browser and make the windows narrow |
| Relay never shows "VICTIM CONNECTED" | Gear address must be `ws://vedant-book6.local:9200`; if Windows asked about Python and the network, allow it |
| Attacker window only, without restarting the rest | `showcase.ps1 attacker` |

Alternative layout: put the phone beside the Pi as the charger touchscreen (`http://<Pi IP>:8080`), and
open the driver app on the laptop instead of scanning. It looks more like a charger, but nobody scans
a QR, which is the most realistic part of Act 0.

## 1. What runs where

| Device | Role | What runs on it | Address |
|---|---|---|---|
| Raspberry Pi 4 | The charger | `securecharge-gateway` (retrofit gateway, custody journal) and `securecharge-kiosk` (charger controller, EV and meter simulation). Both start automatically at boot | charger screen `http://10.213.57.249:8080`, EV simulator `http://10.213.57.249:8080/ev` |
| Laptop 1 | The charging operator | SecureCharge CSMS, legacy CSMS (vulnerable model), payments + driver app, operator console, research dashboard | operator console `http://localhost:8502`, dashboard `http://localhost:8501` |
| Laptop 2 | The attacker | Red-team console and intercepting relay | `http://127.0.0.1:8666` (on laptop 2) |
| Phone A | Charger touchscreen | A browser showing the charger screen, held in portrait | `http://10.213.57.249:8080` |
| Phone B | The driver's phone | Nothing to install: scans the QR code on the charger screen | opens `http://10.213.57.69:8503/c/CP-01` |

All devices join the phone hotspot **"S24 2"**. The IP addresses above are the ones the hotspot gave on
3 December 2026; if they change, `server` prints the current ones. The laptop and the Pi find each
other by name (`vedant-book6.local`, `vedant.local`), so a changed IP does not break their link.

### Ports on laptop 1

| Port | Service | Window title |
|---|---|---|
| 9000 | SecureCharge CSMS (mutual TLS + SC2 HMAC-SHA3-256) | SecureCharge CSMS backend (laptop) |
| 9100 | Legacy CSMS: plain ws://, MD5 checksum, no authentication | LEGACY CSMS - vulnerable model |
| 8503 | Payments + driver app (DemoPay, simulated money) | Payments + driver app |
| 8502 | Operator console: both CSMSs and the payments side by side | Operator console |
| 8501 | Research dashboard (crypto core, targeted collision, compatibility...) | SecureCharge research dashboard |

## 2. Start everything

Open PowerShell in the project folder (`C:\Users\vedan\Downloads\cyber`) for the laptop commands.

**Step 1: hotspot.** Turn on the phone hotspot "S24 2" (with mobile data, so the Pi's clock syncs).
Join both laptops to it.

**Step 2: Raspberry Pi.** Power it on; the charger services start by themselves after about a minute.
If the Pi is already on but the services were stopped, start them from laptop 1 (you type the Pi
password for ssh, then for sudo):

```powershell
ssh vedant@10.213.57.249 "sudo systemctl start securecharge-gateway securecharge-kiosk"
```

**Step 3: laptop 1 (operator).**

```powershell
powershell -ExecutionPolicy Bypass -File scripts\showcase.ps1 server -Fresh
```

Five windows open and the browser shows the operator console. `-Fresh` archives the previous
databases (into `state\archive\`) so every console starts empty. Keep the five windows open. Leave out
`-Fresh` to keep earlier sessions and only start what is missing.

**Step 4: laptop 2 (attacker).** Unzip `SecureCharge-attacker-kit.zip` (made on laptop 1, see section
6) and double-click **`START-ATTACKER.bat`**. The first run needs internet and Python 3.11 or newer.
When Windows asks whether Python may use the network, click **Allow**. The console opens at
`http://127.0.0.1:8666`.

**Step 5: open the screens.**
- Phone A: `http://10.213.57.249:8080` (charger screen, portrait, full screen)
- Laptop 1, second browser window: `http://10.213.57.249:8080/ev` (the car)
- Phone B: nothing yet; it scans the QR code once the car is plugged in

**Step 6: set the starting position** (once per showcase):
- EV simulator: pick a vehicle, battery on arrival about 20 %, target 80 %, cable unplugged.
- Charger screen, gear icon (top right): **SecureCharge retrofit**, legacy address
  `ws://vedant-book6.local:9100`, Save.

## 3. Stop everything

```powershell
powershell -ExecutionPolicy Bypass -File scripts\showcase.ps1 stop
```

That closes every showcase window on laptop 1. On laptop 2, close the attacker window. The Pi can stay
on; to stop its services too:

```powershell
ssh vedant@10.213.57.249 "sudo systemctl stop securecharge-kiosk securecharge-gateway"
```

They start again at the next boot, or with the start command in step 2.

## 4. The demonstration in short

| Act | What happens | Where to look |
|---|---|---|
| 0. Real session | EV page: **Plug in the cable**. Phone B scans the QR, picks INR 200, **Pay with DemoPay**, **Approve hold**. The operator sends a signed remote start; the car charges; Phone B shows live kWh and the final tax invoice (energy, GST, hold released) | Phone A, Phone B, EV page, operator console Payments |
| 1. Legacy charger | Gear: **Legacy firmware**, address `ws://vedant-book6.local:9100`. Tap card, charge, stop | Receipt and the legacy column agree |
| 2. Attacker | Gear: address = relay shown on the attacker console (`ws://<attacker-ip>:9200`). Attacker: **Rewrite the bill in transit**. Charge again (card or QR). Then **Ghost session** and **MD5 collision** against the legacy CSMS | Attacker console: plaintext traffic, TAMPERED; operator console: INR 1.20 bills, revenue lost |
| 3. SecureCharge | Gear: **SecureCharge retrofit**. Charge. Attacker: both attacks against SecureCharge, then again with **stolen TLS certificate** | Attacker console: BLOCKED, BAD_TAG |
| 4. Outage | Start charging, close the SecureCharge CSMS window, stop charging, then run `showcase.ps1 backend` | Phone A amber banner; then exactly one bill |

Full script: [docs/SHOWCASE.md](docs/SHOWCASE.md).

**Rules while presenting**
- Change the charger profile (gear) only between sessions.
- Use `server -Fresh` only when the charger is idle (not charging, authorising or finishing).
- To bring the SecureCharge CSMS back after the outage act, run
  `powershell -ExecutionPolicy Bypass -File scripts\showcase.ps1 backend` (type it in advance).

## 5. Laptop command reference (`scripts\showcase.ps1`)

Run each as `powershell -ExecutionPolicy Bypass -File scripts\showcase.ps1 <action>`.

| Action | What it does |
|---|---|
| `server` | Starts whichever of the five services is not running, then opens the consoles |
| `server -Fresh` | Same, after archiving the old databases (all windows must be closed first; run `stop`) |
| `backend` | Starts only the SecureCharge CSMS window (after the outage act) |
| `stop` | Closes every showcase window on this laptop |
| `server -Solo` | One-laptop mode (section 0): also starts the red-team console and opens the charger screen and EV simulator windows |
| `attacker` | Starts only the red-team console (8666, relay 9200) on this laptop |
| `attacker-kit` | Builds `dist\SecureCharge-attacker-kit.zip` for laptop 2 (includes a copy of the lab TLS certificate, never the HMAC key) |
| `provision` | Re-pairs the Pi with this laptop: new 30-day lab certificate, copies the charger key and certificate to the Pi, switches the Pi to charger mode and self-tests. Needed only if the pairing breaks (see section 7) |

Options: `-Pi <IP>` and `-LaptopHost <IP>` when the network blocks `.local` names; `-Gpio` with
`provision` if status LEDs are wired to the Pi.

## 6. One-time setup (already done)

- The Pi is installed and paired with this laptop (`provision` was run on 3 December 2026).
- The attacker kit: run `showcase.ps1 attacker-kit`, copy `dist\SecureCharge-attacker-kit.zip` to
  laptop 2, unzip it, run `START-ATTACKER.bat` once with internet.
- Recommended: `ssh-keygen -R vedant.local` on laptop 1 (removes an old key from a previous Pi install,
  which otherwise causes a "REMOTE HOST IDENTIFICATION HAS CHANGED" warning), and change the Pi
  password with `passwd` on the Pi.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| Phone cannot open a `.local` address | Use the IP addresses; Android rarely resolves `.local` names |
| Charger screen does not load at all | Is the Pi on and on the hotspot? Start its services (section 2, step 2). Check with `ssh vedant@10.213.57.249 "systemctl status securecharge-kiosk securecharge-gateway"` |
| "App payments unavailable" on the charger screen | The payments window on laptop 1 is closed: run `showcase.ps1 server` |
| "Pay" is greyed out on Phone B | Plug the car in on the EV page first |
| "Session not started: REFUSED: INVALID_MESSAGE" | The operator still has an open session on connector 1. With the charger idle: `showcase.ps1 stop`, then `showcase.ps1 server -Fresh` |
| Amber "Operator offline" banner in secure mode | The SecureCharge CSMS window is closed: `showcase.ps1 backend`. Requests are kept safely and delivered when it is back |
| "Operator unreachable" in legacy mode | The legacy CSMS window is closed, or the gear address is wrong (or the attacker console is closed when routed through it) |
| Attacker console cannot reach the CSMSs | Start it with addresses: `START-ATTACKER.bat --legacy ws://<laptop-1 IP>:9100 --secure wss://<laptop-1 IP>:9000` |
| Relay never shows "VICTIM CONNECTED" | Laptop 2's firewall blocked port 9200 (allow Python), or the gear address is wrong |
| `EXPIRED` or `FUTURE_TIMESTAMP` | The Pi clock is not synchronized: the hotspot needs mobile data. Check with `ssh vedant@10.213.57.249 timedatectl` |
| The Pi cannot reach the laptop by name (self-test or secure mode keeps waiting) | Re-pair by IP: `showcase.ps1 stop`, then `showcase.ps1 provision -Pi <Pi IP> -LaptopHost <laptop IP>`, then `server` |
| Typing `python` fails | Use `.venv\Scripts\python.exe` |
| A window shows a Python error | Note the message, close it and run `showcase.ps1 server` again |

**Useful Pi commands** (run on the Pi after `ssh -4 vedant@vedant.local` or `ssh vedant@10.213.57.249`)

```bash
systemctl status 'securecharge-*'               # are the services running?
journalctl -u securecharge-gateway -f           # watch the gateway (custody journal, outages)
journalctl -u securecharge-kiosk -f             # watch the charger controller
sudo /opt/securecharge/deploy/pi/selftest.sh    # 5 security checks against the laptop CSMS
sudo systemctl restart securecharge-kiosk securecharge-gateway
```

## 8. Project commands (research, tests, paper)

From the project folder on laptop 1:

```powershell
.venv\Scripts\python.exe -m securecharge ps-check        # re-derives every problem-statement claim (11/11)
.venv\Scripts\python.exe -m pytest                        # 162 tests
.venv\Scripts\python.exe -m securecharge targeted         # targeted MD5 collision (INR 150 vs INR 1.20)
.venv\Scripts\python.exe -m securecharge length-extension # why SHA-3 rather than SHA-256
.venv\Scripts\python.exe -m securecharge compat --interop # backward compatibility with an independent OCPP library
.venv\Scripts\python.exe -m streamlit run dashboard.py    # research dashboard on its own
```

The research paper is `output/pdf/SecureCharge_Research_Paper.pdf`; the measured evidence is in
`artifacts/` (desktop, pilot and the three Raspberry Pi runs). See [README.md](README.md) for the rest.

## 9. What is simulated (say it if asked)

- The car, the energy meter and the money: the meter runs at 60x speed, and DemoPay is a fictional
  wallet that never asks for card numbers, UPI PINs or passwords.
- The attacker's position on the network: the charger is pointed at the attacker's relay to stand in
  for a rogue Wi-Fi access point or compromised router. All traffic after that point is real.
- The legacy CSMS is our model of legacy behaviour, not a real vendor's product.
- The "stolen certificate" is a copy of the lab certificate put in the attacker kit on purpose.
- Remote start and stop use a showcase command channel (the charger polls the operator), authenticated
  with HMAC-SHA3-256 under the charger key.
