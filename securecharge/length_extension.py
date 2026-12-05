"""Length-extension analysis of secret-prefix MACs: tag = H(secret || message).

Legacy embedded code sometimes authenticates data by hashing a shared secret
in front of it instead of using HMAC. With a Merkle-Damgard hash (MD5, SHA-1,
SHA-256) the tag is the final chaining value, so a valid tag for
``message || glue-padding || suffix`` follows from (message, tag) alone. The
SHA3-256 sponge never outputs its 512-bit capacity, so the same construction
does not extend; HMAC (RFC 2104) prevents it for every hash. SC2 uses HMAC.

LCFG-1 is a SYNTHETIC tariff-configuration format used only to show that
whether a cryptographic extension becomes a billing change depends on parser
tolerance: a strict JSON parser rejects the glue bytes, a lenient
``key=value`` parser with last-key-wins does not.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass

from .hashlab import LABELS, MERKLE_DAMGARD, SHA3_256

ALGORITHMS = ("md5", "sha1", "sha256", "sha3_256")
DEMO_SECRET = b"lab-only-shared-secret-0123456789"  # public fixture, never a deployment key
LCFG_KEYS = ("station", "tariff_paise_per_kwh", "valid_until")
LCFG_BODY = b"station=CP-01\ntariff_paise_per_kwh=1200\nvalid_until=2026-12-31\n"
LCFG_SUFFIX = b"\ntariff_paise_per_kwh=1\n"


def prefix_mac(algorithm: str, secret: bytes, message: bytes) -> bytes:
    """The legacy construction under analysis. Do not use: see module docstring."""
    return hashlib.new(algorithm, secret + message).digest()


def verify_prefix_mac(algorithm: str, secret: bytes, message: bytes, tag: bytes) -> bool:
    return hmac.compare_digest(prefix_mac(algorithm, secret, message), tag)


def extend(algorithm: str, tag: bytes, secret_length: int, message_length: int, suffix: bytes) -> tuple[bytes, bytes]:
    """Return (bytes to append to the message, candidate tag for the longer message), keyless.

    Exact for Merkle-Damgard. For SHA3-256 the 1344 unrevealed state bits are
    guessed as zero, so the candidate is wrong except with probability 2^-1344.
    """
    if algorithm == "sha3_256":
        glue = SHA3_256.pad(secret_length + message_length)
        processed = secret_length + message_length + len(glue)
        return glue + suffix, SHA3_256.resume_guess(tag, suffix, processed)
    if algorithm not in MERKLE_DAMGARD:
        raise ValueError(f"unknown algorithm {algorithm!r}")
    md = MERKLE_DAMGARD[algorithm]
    glue = md.padding(secret_length + message_length)
    processed = secret_length + message_length + len(glue)
    return glue + suffix, md.resume(md.decode(tag), suffix, processed)


def parse_lcfg(data: bytes) -> dict[str, str]:
    """Lenient legacy parser: one key=value per line, last key wins, junk skipped."""
    config: dict[str, str] = {}
    for line in data.split(b"\n"):
        key, sep, value = line.partition(b"=")
        try:
            name, text = key.decode("ascii"), value.decode("ascii")
        except UnicodeDecodeError:
            continue
        if sep and name in LCFG_KEYS:
            config[name] = text
    return config


def parse_strict_json(data: bytes) -> dict | None:
    try:
        value = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    return value if isinstance(value, dict) else None


@dataclass(frozen=True)
class ExtensionResult:
    algorithm: str
    revealed_state_bits: int  # of the internal state, how much the tag discloses
    hidden_state_bits: int
    forged_tag_verifies: bool  # keyless candidate accepted by the prefix-MAC check
    tariff_if_accepted: str | None  # tariff a lenient LCFG-1 parser would apply
    strict_json_parses: bool  # whether the same extension survives a strict JSON parser
    hmac_forged_tag_verifies: bool  # the same procedure against HMAC
    note: str


def _state_bits(algorithm: str) -> tuple[int, int]:
    if algorithm == "sha3_256":
        return 8 * SHA3_256.output, 1600 - 8 * SHA3_256.output
    return 8 * MERKLE_DAMGARD[algorithm].digest_size, 0


def analyse(algorithm: str, secret: bytes = DEMO_SECRET) -> ExtensionResult:
    """Run the keyless extension procedure and report which checks accept its output."""
    tag = prefix_mac(algorithm, secret, LCFG_BODY)
    appended, candidate = extend(algorithm, tag, len(secret), len(LCFG_BODY), LCFG_SUFFIX)
    extended = LCFG_BODY + appended
    accepted = verify_prefix_mac(algorithm, secret, extended, candidate)
    json_body = json.dumps({"tariff_paise_per_kwh": 1200}).encode()
    json_appended, _ = extend(
        algorithm, prefix_mac(algorithm, secret, json_body), len(secret), len(json_body), LCFG_SUFFIX
    )
    hmac_attempt = extend(
        algorithm, hmac.digest(secret, LCFG_BODY, algorithm), len(secret), len(LCFG_BODY), LCFG_SUFFIX
    )
    revealed, hidden = _state_bits(algorithm)
    return ExtensionResult(
        algorithm=LABELS[algorithm],
        revealed_state_bits=revealed,
        hidden_state_bits=hidden,
        forged_tag_verifies=accepted,
        tariff_if_accepted=parse_lcfg(extended).get("tariff_paise_per_kwh") if accepted else None,
        strict_json_parses=parse_strict_json(json_body + json_appended) is not None,
        hmac_forged_tag_verifies=hmac.compare_digest(hmac.digest(secret, extended, algorithm), hmac_attempt[1]),
        note=(
            "tag is the whole final chaining value"
            if not hidden
            else f"tag reveals {revealed} of 1600 sponge bits; the {SHA3_256.capacity_bits}-bit capacity is never output"
        ),
    )


def report() -> list[ExtensionResult]:
    return [analyse(algorithm) for algorithm in ALGORITHMS]
