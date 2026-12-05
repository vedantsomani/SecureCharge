"""Optional Raspberry Pi GPIO status lights for the gateway and backend services.

A spec maps roles to BCM pin numbers, for example ``ok=17,alert=27,wait=22``:

    ok     flashes when an authenticated message is accepted
    alert  flashes when a message is rejected (bad tag, replay, downgrade, ...)
    wait   stays lit while the gateway holds requests it cannot yet deliver

An empty spec disables the lights. GPIO faults are logged and never stop billing.
"""

from __future__ import annotations
import logging
import time

logger = logging.getLogger(__name__)
ROLES = ("ok", "alert", "wait")
GPIO_HINT = "on Raspberry Pi OS: sudo apt install python3-gpiozero python3-lgpio"


def parse_spec(spec: str) -> dict[str, int]:
    pins: dict[str, int] = {}
    for part in filter(None, (item.strip() for item in spec.split(","))):
        role, sep, pin = part.partition("=")
        role, pin = role.strip(), pin.strip()
        if not sep or role not in ROLES or not pin.isdigit() or not 2 <= int(pin) <= 27:
            raise ValueError(f"invalid indicator entry {part!r}; expected e.g. ok=17,alert=27,wait=22")
        if role in pins:
            raise ValueError(f"indicator role {role!r} given twice")
        pins[role] = int(pin)
    if len(set(pins.values())) != len(pins):
        raise ValueError("indicator pins must be distinct")
    return pins


class Indicator:
    """No lights. Also the base interface used by the services."""

    def verdict(self, accepted: bool) -> None:
        pass

    def waiting(self, active: bool) -> None:
        pass

    def self_check(self) -> list[str]:
        return []

    def close(self) -> None:
        pass


class GpioIndicator(Indicator):
    def __init__(self, pins: dict[str, int], led_factory=None) -> None:
        if led_factory is None:
            try:
                from gpiozero import LED
            except ImportError as exc:
                raise RuntimeError("GPIO indicator needs gpiozero; " + GPIO_HINT) from exc
            led_factory = LED
        self.pins = dict(pins)
        self.leds = {role: led_factory(pin) for role, pin in pins.items()}

    def _safe(self, role: str, action: str, **kwargs) -> None:
        led = self.leds.get(role)
        if led is None:
            return
        try:
            getattr(led, action)(**kwargs)
        except Exception as exc:  # A failed light must not interrupt the charging path.
            logger.warning("indicator %s %s failed: %s", role, action, exc)

    def verdict(self, accepted: bool) -> None:
        self._safe("ok" if accepted else "alert", "blink", on_time=0.4, off_time=0.1, n=1, background=True)

    def waiting(self, active: bool) -> None:
        self._safe("wait", "on" if active else "off")

    def self_check(self) -> list[str]:
        lit = []
        for role in ROLES:
            if role in self.leds:
                self._safe(role, "on")
                time.sleep(0.8)
                self._safe(role, "off")
                lit.append(f"{role} (GPIO{self.pins[role]})")
        return lit

    def close(self) -> None:
        for role in self.leds:
            self._safe(role, "off")
            self._safe(role, "close")


def from_spec(spec: str | None, led_factory=None) -> Indicator:
    pins = parse_spec(spec or "")
    return GpioIndicator(pins, led_factory) if pins else Indicator()
