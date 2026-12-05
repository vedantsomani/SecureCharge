"""Firmware image integrity: legacy MD5 manifest vs signed SHA3-256 manifest.

FWC-1 is a SYNTHETIC, inert charger firmware image specified for this study:

    [0:128]    vendor build block; byte 19 bit 7 selects the calibration profile
    [128:132]  b"FWC1"
    [132:136]  profile 0 energy gain, parts per million, big-endian u32
    [136:140]  profile 1 energy gain, parts per million, big-endian u32
    [140:]     common body (placeholder bytes; nothing here executes)

Built from the published Wang-Yu blocks plus a common suffix (see
``securecharge.targeted``), two images share one MD5 but apply different gains.
A bootloader that trusts an MD5 manifest installs either. The upgrade is a
manifest naming SHA3-256, size, model and version, signed with Ed25519, plus a
monotonic installed-version counter (anti-rollback). The charger holds only
the public key.
"""

from __future__ import annotations

import struct
from dataclasses import asdict, dataclass
from typing import Any

from .collision import COLLISION_A, COLLISION_B
from .crypto import md5_hex, sha3_256_hex
from .messages import price_for
from .serialization import canonical_json, parse_json
from .targeted import SELECTOR_BIT, SELECTOR_OFFSET

MAGIC = b"FWC1"
MODEL = "FWC-1 synthetic inert firmware image; no real charger firmware is claimed"
DEVICE_MODEL = "SC-AC22-LEGACY"
BODY = b"FWC-1 metering application placeholder v2.3.1\x00".ljust(256, b"\x00")
PPM = 1_000_000
HONEST_GAIN_PPM, SUBSTITUTED_GAIN_PPM = 1_000_000, 8_000
MANIFEST_FORMAT = "SecureCharge/fw-manifest-1"


class FirmwareError(ValueError):
    pass


def build_images(honest_gain_ppm: int = HONEST_GAIN_PPM, substituted_gain_ppm: int = SUBSTITUTED_GAIN_PPM):
    """(honest image, substituted image): same MD5, different active calibration gain."""
    for gain in (honest_gain_ppm, substituted_gain_ppm):
        if type(gain) is not int or not 0 < gain <= 2 * PPM:
            raise FirmwareError("gain must be in (0, 2_000_000] ppm")
    suffix = MAGIC + struct.pack(">II", substituted_gain_ppm, honest_gain_ppm) + BODY
    return COLLISION_A + suffix, COLLISION_B + suffix


def calibration_gain(image: bytes) -> int:
    if len(image) < 140 or image[128:132] != MAGIC:
        raise FirmwareError("not an FWC-1 image")
    profile = (image[SELECTOR_OFFSET] >> SELECTOR_BIT) & 1
    return struct.unpack(">I", image[132 + 4 * profile : 136 + 4 * profile])[0]


def reported_wh(image: bytes, delivered_wh: int) -> int:
    return delivered_wh * calibration_gain(image) // PPM


class LegacyBootloader:
    """Installs an image whose MD5 equals the manifest digest."""

    def __init__(self, manifest_md5: str) -> None:
        self.manifest_md5 = manifest_md5

    def accepts(self, image: bytes) -> bool:
        try:
            calibration_gain(image)
        except FirmwareError:
            return False
        return md5_hex(image) == self.manifest_md5


def manifest_bytes(image: bytes, *, version: int, model: str = DEVICE_MODEL) -> bytes:
    return canonical_json(
        {
            "format": MANIFEST_FORMAT,
            "model": model,
            "version": version,
            "size": len(image),
            "sha3_256": sha3_256_hex(image),
        }
    )


def generate_signing_key():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    return Ed25519PrivateKey.generate()


def sign(private_key, image: bytes, *, version: int, model: str = DEVICE_MODEL) -> tuple[bytes, bytes]:
    manifest = manifest_bytes(image, version=version, model=model)
    return manifest, private_key.sign(manifest)


class SecureBootloader:
    """Ed25519-signed SHA3-256 manifest, model binding, and anti-rollback."""

    def __init__(self, public_key, *, installed_version: int, model: str = DEVICE_MODEL) -> None:
        self.public_key, self.installed_version, self.model = public_key, installed_version, model

    def check(self, image: bytes, manifest: bytes, signature: bytes) -> str:
        from cryptography.exceptions import InvalidSignature

        try:
            self.public_key.verify(signature, manifest)
        except InvalidSignature:
            return "BAD_SIGNATURE"
        fields = parse_json(manifest)
        if not isinstance(fields, dict) or fields.get("format") != MANIFEST_FORMAT:
            return "MALFORMED_MANIFEST"
        if fields["model"] != self.model:
            return "WRONG_MODEL"
        if fields["size"] != len(image) or fields["sha3_256"] != sha3_256_hex(image):
            return "DIGEST_MISMATCH"
        if type(fields["version"]) is not int or fields["version"] <= self.installed_version:
            return "ROLLBACK"
        try:
            calibration_gain(image)
        except FirmwareError:
            return "MALFORMED_IMAGE"
        return "ACCEPTED"

    def install(self, image: bytes, manifest: bytes, signature: bytes) -> str:
        verdict = self.check(image, manifest, signature)
        if verdict == "ACCEPTED":
            self.installed_version = parse_json(manifest)["version"]
        return verdict


@dataclass(frozen=True)
class FirmwareExperiment:
    model: str
    image_bytes: int
    manifest_md5: str
    md5_equal: bool
    sha3_equal: bool
    honest_gain_ppm: int
    substituted_gain_ppm: int
    delivered_wh: int
    honest_reported_wh: int
    substituted_reported_wh: int
    honest_bill_paise: int
    substituted_bill_paise: int
    legacy_installs_honest: bool
    legacy_installs_substituted: bool
    secure_honest: str
    secure_substituted: str
    secure_replayed_old_version: str


def run(delivered_wh: int = 12_500) -> FirmwareExperiment:
    honest, substituted = build_images()
    legacy = LegacyBootloader(md5_hex(honest))
    key = generate_signing_key()
    manifest, signature = sign(key, honest, version=7)
    boot = SecureBootloader(key.public_key(), installed_version=6)
    substituted_verdict = boot.check(substituted, manifest, signature)
    honest_verdict = boot.install(honest, manifest, signature)
    return FirmwareExperiment(
        model=MODEL,
        image_bytes=len(honest),
        manifest_md5=md5_hex(honest),
        md5_equal=md5_hex(honest) == md5_hex(substituted),
        sha3_equal=sha3_256_hex(honest) == sha3_256_hex(substituted),
        honest_gain_ppm=calibration_gain(honest),
        substituted_gain_ppm=calibration_gain(substituted),
        delivered_wh=delivered_wh,
        honest_reported_wh=reported_wh(honest, delivered_wh),
        substituted_reported_wh=reported_wh(substituted, delivered_wh),
        honest_bill_paise=price_for(reported_wh(honest, delivered_wh)),
        substituted_bill_paise=price_for(reported_wh(substituted, delivered_wh)),
        legacy_installs_honest=legacy.accepts(honest),
        legacy_installs_substituted=legacy.accepts(substituted),
        secure_honest=honest_verdict,
        secure_substituted=substituted_verdict,
        secure_replayed_old_version=boot.check(honest, manifest, signature),
    )


def report() -> dict[str, Any]:
    return asdict(run())
