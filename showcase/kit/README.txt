SecureCharge showcase - attacker laptop kit
==========================================

For an authorized classroom demonstration against the team's own lab equipment only.

1. Join the same phone hotspot as the operator laptop and the Raspberry Pi.
2. Windows: double-click START-ATTACKER.bat.   macOS/Linux: ./start-attacker.sh
   The first run creates a Python environment and installs three packages.
3. If Windows asks whether Python may use this network, allow it (the relay listens on port 9200).
4. The red-team console opens at http://127.0.0.1:8666.

If the operator laptop cannot be found by name, give its address:
   START-ATTACKER.bat --legacy ws://<operator IP>:9100 --secure wss://<operator IP>:9000

What is in here
- showcase/attacker_console.py and showcase/static/attacker.html: the console and its relay.
- securecharge/: the project's message formats, reused so the attacker speaks the same protocol.
- showcase/stolen/: a copy of the charger's lab TLS certificate, to demonstrate the "stolen
  certificate" scenario. It is NOT the charger's HMAC key. Delete this kit after the showcase.

No new MD5 collisions are computed; the published Wang-Yu blocks are reused.
