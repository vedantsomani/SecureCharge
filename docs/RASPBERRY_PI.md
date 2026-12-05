# Raspberry Pi 4 deployment

This guide puts SecureCharge on a Raspberry Pi 4 as real, always-on services:
the gateway, the backend and the dashboard run under systemd, start on boot, use
mutual TLS between them, and can drive three status LEDs on the GPIO header.

It still does not connect to a real charger or energy meter. The charger is the
`charger-demo` simulator, and the gateway models the vendor checksum.

**Tested on hardware (3 December 2026).** Raspberry Pi 4 Model B Rev 1.4 (8 GB),
Raspberry Pi OS on Debian 13 (trixie), Python 3.13.5, installed in standalone mode
without `--gpio`:

| Step | Result | Evidence |
|---|---|---|
| Section 4, install (run twice; the re-run kept keys and data) | All three services running and enabled; self-test 5/5 | `artifacts/pi-deployment/selftest.txt`, `install.log` |
| Full test suite on the board | 162 passed in 27 s | `artifacts/pi-validation.xml` |
| `ps-check` on the board | 11/11 claims hold, 1.5 s | `artifacts/pi-deployment/ps-check.txt` |
| Section 6, outage (service stop, not a power cut) | Request held for 30 s through 5 failed deliveries, then exactly one bill; custody audit 24 events (cumulative), 0 pending | `artifacts/pi-deployment/outage/` |
| Section 8, measurements | 3 runs × 500 samples; request median 7.06–7.27 ms; 39.9–46.7 °C; throttled 0x0 | `artifacts/pi-run-01` to `pi-run-03`, `artifacts/pi-deployment/conditions.txt` |

The Pi-as-gateway split (section 7) was also run on 3 December 2026: self-test 5/5
from the Pi against the laptop CSMS, and a CSMS outage mid-session ended with exactly
one bill on the laptop. Still open: the LEDs (section 3) and the power-cut step
(section 6, step 5).

## 1. What you need

| Item | Notes |
|---|---|
| Raspberry Pi 4 (2 GB or more) | Pi 5 also works |
| microSD card, 16 GB or more | A good A1/A2 card; SQLite runs with `synchronous=FULL` |
| Official 5.1 V 3 A USB-C supply | Under-voltage causes throttling and corrupts measurements |
| Network | Ethernet or Wi-Fi on the same network as your laptop |
| Optional: 3 LEDs (green, red, amber), 3 × 330 Ω resistors, breadboard, 4 jumper wires | For the status lights |

## 2. Prepare the Pi

1. Flash **Raspberry Pi OS Lite (64-bit)** with Raspberry Pi Imager. In the
   Imager's OS customisation settings, set the hostname to `securecharge`, create
   your user, add Wi-Fi if needed, and enable SSH.
2. Boot the Pi and connect from your laptop:

   ```bash
   ssh <your-user>@securecharge.local
   sudo apt update && sudo apt full-upgrade -y
   timedatectl            # "System clock synchronized: yes" is required, see section 9
   ```

3. Get the project onto the Pi. Clone it from GitHub:

   ```bash
   sudo apt install -y git
   git clone https://github.com/vedantsomani/SecureCharge.git ~/securecharge
   ```

   Or copy it from your laptop without the Windows `.venv`, secrets or state:

   ```powershell
   git archive --format=tar.gz -o securecharge.tar.gz HEAD
   scp securecharge.tar.gz <your-user>@securecharge.local:~
   ```

   ```bash
   mkdir ~/securecharge && tar -xzf ~/securecharge.tar.gz -C ~/securecharge
   ```

## 3. Wire the status LEDs (optional)

Each LED goes from a GPIO pin, through a 330 Ω resistor, to ground. The long leg
of the LED (anode) faces the resistor and the GPIO pin. The short leg (cathode)
goes to ground.

| LED | Meaning | GPIO (BCM) | Physical pin |
|---|---|---|---|
| Green | Message accepted | GPIO17 | 11 |
| Red | Message rejected: bad tag, replay, unsigned, expired | GPIO27 | 13 |
| Amber | Gateway is holding requests because the backend is unreachable | GPIO22 | 15 |
| — | Common ground | GND | 9 |

```text
 Pi header (pin 1 is next to the SD card end, odd pins on the inner row)

 pin 9  GND  ─────────────────────────┬──────────┬──────────┐
 pin 11 GPIO17 ──[330Ω]──►|── green ──┘          │          │
 pin 13 GPIO27 ──[330Ω]──►|── red   ─────────────┘          │
 pin 15 GPIO22 ──[330Ω]──►|── amber ────────────────────────┘
                        (anode → cathode)
```

After installing with `--gpio` (next section), check the wiring. Each LED lights
for about a second, in turn:

```bash
sudo systemctl stop securecharge-backend securecharge-gateway   # they own the pins while running
cd /opt/securecharge && sudo .venv/bin/python -m securecharge lights --indicator ok=17,alert=27,wait=22
sudo systemctl start securecharge-backend securecharge-gateway
```

## 4. Install

Everything on one Pi (gateway, backend and dashboard):

```bash
cd ~/securecharge
sudo bash deploy/pi/install.sh --gpio        # leave out --gpio if you have no LEDs
```

The installer:

- installs the system packages and creates a `securecharge` service account with
  no login shell;
- copies the code to `/opt/securecharge`, which is owned by root and read-only to
  the services, and builds a Python environment there;
- creates the charger HMAC key in `/etc/securecharge/keys.json` and a private lab
  CA with certificates in `/etc/securecharge/pki/`. The certificates are valid
  for 180 days. The CA private key is moved to `/root/securecharge-lab-ca/`, where
  the services cannot read it;
- writes every setting to `/etc/securecharge/securecharge.env` and installs three
  systemd services: `securecharge-backend`, `securecharge-gateway` and
  `securecharge-dashboard`;
- starts the services and runs the self-test.

It is safe to run again, for example after `git pull`. Keys, certificates and
databases are kept. Re-running it is also how you change settings: pass different
options and it rewrites the env file, keeping the previous one as `.bak`.

| Option | Effect |
|---|---|
| `--gpio` | Drive the LEDs in section 3 |
| `--no-dashboard` | Skip the dashboard service |
| `--dashboard-address 127.0.0.1` | Make the dashboard reachable only through an SSH tunnel. Use this on shared or untrusted networks: the dashboard has no login |
| `--charger CP-02` | Use a different charger identity |
| `--cert-days 30` | Certificate lifetime, 1–365 days |
| `--renew-certs` | Issue new lab certificates, for example before they expire |

The installer finishes by printing the dashboard address, for example
`http://192.168.1.42:8501`. Open it on your laptop and go to the **Live Pi** tab.

## 5. Check the deployment

```bash
sudo /opt/securecharge/deploy/pi/selftest.sh
```

```text
SecureCharge self-test for CP-01 against wss://localhost:9000
  [PASS] gateway_round_trip   CALLRESULT via gateway and backend
  [PASS] signed_accepted      accepted; reply authenticated
  [PASS] replay_rejected      refused with REPLAY
  [PASS] altered_rejected     refused with BAD_TAG
  [PASS] unsigned_rejected    connection closed by backend (code 1008)
All checks passed.
```

The self-test talks to the running services over the same mutual-TLS link the
gateway uses. It checks that a correctly signed message is accepted and that its
reply is authenticated. It also checks that a resent copy, a copy with a changed
meter reading and an unsigned copy are all refused. The probes are Heartbeats, or
are refused before billing, so they never create a bill. With `--gpio` you will see
green, then red three times. The **Live Pi** tab shows each decision as it arrives.

Useful commands:

```bash
systemctl status 'securecharge-*'
journalctl -u 'securecharge-*' -f                  # follow all three logs
sudo systemctl restart securecharge-gateway
```

## 6. Demo: outage and recovery on real hardware

Run this in an SSH session while the dashboard's **Live Pi** tab is open on the
laptop:

```bash
cd /opt/securecharge
.venv/bin/python -m securecharge charger-demo --pause-before-stop 20
```

1. The simulator starts a session. The green LED flashes and the decision appears
   on the dashboard.
2. During the 20-second pause, in a second SSH session:
   `sudo systemctl stop securecharge-backend`.
3. The stop request reaches the gateway, which records it in its custody journal
   and cannot deliver it. The **amber** LED comes on.
4. `sudo systemctl start securecharge-backend`. The gateway delivers the retained
   request, amber goes off, green flashes, and exactly one bill appears.
5. Pull the Pi's power during step 3 to show that the request survives a real
   power cut. This is the physical test that section 8 asks you to record.

Check the custody journal and export an anchor:

```bash
sudo runuser -u securecharge -- /opt/securecharge/.venv/bin/python -m securecharge blackbox-audit \
  --keys /etc/securecharge/keys.json --outbox /var/lib/securecharge/blackbox.sqlite \
  --export-anchor /var/lib/securecharge/anchor-001.json
```

The anchor is only useful when it is kept independently of the Pi, so copy it to the laptop:

```bash
sudo install -m 0644 /var/lib/securecharge/anchor-001.json ~/anchor-001.json   # then scp it off the Pi
```

## 7. Pi as gateway, laptop as backend

This split mirrors a real retrofit: the Pi sits beside the charger, and the CSMS
runs elsewhere. `scripts/showcase.ps1 provision` automates the steps below from the
laptop, using mDNS names so IP changes do not matter; [SHOWCASE.md](SHOWCASE.md) is
the presentation runbook. The manual steps are:

On the **laptop**, create certificates whose name matches the laptop. Use its LAN
IP address, or a DNS name that the Pi can resolve:

```powershell
python -m securecharge keygen --out secrets/pi.keys.json --charger CP-01 --kid cp-01-v1
python -m securecharge lab-pki --out secrets/lab-pki --charger CP-01 --hostname 192.168.1.20 --days 180
python -m securecharge serve backend --keys secrets/pi.keys.json --host 0.0.0.0 --port 9000 --database state/backend.sqlite --cert secrets/lab-pki/backend.pem --tls-key secrets/lab-pki/backend-key.pem --client-ca secrets/lab-pki/ca.pem
```

Allow inbound TCP 9000 through the Windows firewall for your private network.
Copy **only** these files to the Pi. Never copy `ca-key.pem`:

```powershell
ssh <your-user>@securecharge.local "sudo install -d -m 0750 /etc/securecharge/pki"
scp secrets/pi.keys.json secrets/lab-pki/ca.pem secrets/lab-pki/gateway.pem secrets/lab-pki/gateway-key.pem <your-user>@securecharge.local:~
```

On the **Pi**:

```bash
sudo mv ~/pi.keys.json /etc/securecharge/keys.json
sudo mv ~/ca.pem ~/gateway.pem ~/gateway-key.pem /etc/securecharge/pki/
cd ~/securecharge
sudo bash deploy/pi/install.sh --mode gateway --upstream wss://192.168.1.20:9000 --gpio
sudo /opt/securecharge/deploy/pi/selftest.sh
```

In this mode the Pi's LEDs show the backend's answers as the gateway receives
them: green for accepted and red for refused. Amber still means the laptop is
unreachable. To see the live decisions, run the dashboard on the laptop with
`SECURECHARGE_LIVE_DB=state/backend.sqlite`.

## 8. Collect hardware measurements

The measurements need no keys, so run them as your own user:

```bash
cd /opt/securecharge
export PYTHONDONTWRITEBYTECODE=1
.venv/bin/python scripts/measure_pi.py --out ~/pi-runs/pi-run-01 --samples 500
.venv/bin/python scripts/measure_pi.py --out ~/pi-runs/pi-run-02 --samples 500
.venv/bin/python scripts/measure_pi.py --out ~/pi-runs/pi-run-03 --samples 500
.venv/bin/python scripts/verify_artifacts.py ~/pi-runs/pi-run-01
```

The measurement script refuses to run on anything that is not a Raspberry Pi
board, so desktop results can never be labelled as Pi data. Every output directory
must be new. Use three independent runs, and compare run-level medians rather than
treating every within-run observation as an independent device. Record the model,
RAM, OS, Python/OpenSSL versions, power supply, cooling, CPU governor, ambient
conditions and any other running processes.

Record the board's temperature and throttling state before and after each run:

```bash
vcgencmd measure_temp
vcgencmd get_throttled     # 0x0 means no under-voltage or throttling
```

Copy the run directories back to the laptop's `artifacts/` folder to include them
in the paper and dashboard. Do not infer power or energy use from latency: use an
external power meter if you report it. `tracemalloc` numbers are Python allocation
peaks, not complete RSS or firmware RAM.

## 9. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Self-test shows `EXPIRED` or `FUTURE_TIMESTAMP` | The Pi has no battery-backed clock. Make sure `timedatectl` says the clock is synchronized before starting the services |
| A service is `FAILED` right after install | `journalctl -u securecharge-gateway -n 50`. A `gpiozero`/`lgpio` error means the LEDs were enabled without `--gpio` packages: re-run the installer with `--gpio` |
| `GPIO busy` | Another process holds the pin. Stop the services before running `securecharge lights` |
| TLS errors after months of uptime | The lab certificates expired: `sudo bash deploy/pi/install.sh --renew-certs` (standalone mode) |
| Gateway mode: `certificate verify failed` | The backend certificate does not name the address in `--upstream`. Re-issue it with `--hostname` set to that address |
| Dashboard unreachable from the laptop | Check the address the installer printed, the `--dashboard-address` setting, and that both devices are on the same network |
| `bash\r: No such file or directory` | The scripts were copied with Windows line endings. Use `git clone` or `git archive` as in section 2 |

Remove everything except keys, certificates and data with
`sudo bash /opt/securecharge/deploy/pi/uninstall.sh`. Add `--purge` to delete those
too, after archiving any journals and anchors you need.

## 10. Limits of this deployment

- **No real charger or meter.** Connecting a real charger or meter needs a
  correctly engineered trusted adapter for that charger's actual vendor checksum
  and record format.
- **Lab certificates only.** The lab PKI is for a lab. A real deployment needs an
  operated device PKI with revocation, and key provisioning that does not involve
  copying files by hand.
- **Recovery has only been tested in software.** The black-box journal preserves
  requests and verified receipts across outages, and never invents success
  responses. Physical power-cut recovery must be measured on the board (section 6,
  step 5) before it is claimed.
- **SD-card durability is assumed.** SQLite durability assumes the OS, the
  filesystem and the SD card honour sync requests. Use a good card and a stable
  supply, and a UPS for anything beyond a demo.
