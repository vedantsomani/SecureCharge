"""Collision risk analysis for MD5/SHA-1 in a legacy EV charging system.

This is the written half of problem statement #18: an inventory of the places a
legacy charge-point management system (CSMS) tends to rely on a weak hash, what
breaks if that hash is collided or forged, and what to migrate each one to. It
is reference data - the CLI and dashboard render it, and the README cites it.

Two different MD5 weaknesses appear below and should not be conflated:

* Collision     - the attacker controls *both* messages and makes them share a
                  hash. Practical for MD5 since 2004; chosen-prefix collisions
                  (two meaningful, attacker-chosen documents) since 2007, as
                  used to forge a CA certificate in the Flame malware (2012).
* Keyless checksum forgery (NOT a second-preimage attack) - the attacker edits one
                  existing message and recomputes the hash. This needs no
                  collision at all; it works against *any* unkeyed hash,
                  including SHA-256 or SHA3-256, and is defeated only by a MAC.

Each inventory row names the attacker CAPABILITY it needs. ``CAPABILITY_COST``
records the best published cost of that capability per hash, so the
feasibility matrix and "does a hash swap alone fix it?" are computed, not
asserted. Costs are literature figures, not measurements made here.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class RiskItem:
    area: str
    weak_use: str
    threat: str
    consequence: str
    severity: str  # Critical / High / Medium
    weakness: str  # "collision" or "keyless-forgery"
    replacement: str
    standard: str
    capability: str = "recompute"  # key of CAPABILITIES: what the attacker must be able to do


SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2}

INVENTORY: list[RiskItem] = [
    RiskItem(
        area="StopTransaction integrity",
        weak_use="MD5 checksum over the billing payload (meterStop, transactionId)",
        threat="Edit meterStop, recompute the MD5",
        consequence="Energy is delivered but billed at a fraction of its value (revenue loss)",
        severity="Critical",
        weakness="keyless-forgery",
        replacement="HMAC-SHA3-256 over the payload, keyed per gateway",
        standard="RFC 2104 (HMAC), FIPS 202 (SHA-3)",
    ),
    RiskItem(
        area="Firmware update authenticity",
        weak_use="MD5 digest used to 'verify' a downloaded firmware image",
        threat="Whoever prepares an image before its MD5 is published ships a colliding twin "
        "(identical-prefix; demonstrated by `securecharge firmware`)",
        consequence="A different image passes the integrity check and is installed",
        severity="Critical",
        weakness="collision",
        replacement="Ed25519-signed manifest over SHA3-256, size, model and version, with anti-rollback",
        standard="FIPS 202, RFC 8032, NIST SP 800-193",
        capability="identical-prefix",
    ),
    RiskItem(
        area="SignedData meter record pinned by MD5",
        weak_use="Expected MD5 of a binary meter record retained to validate a later upload",
        threat="A record prepared with a colliding twin; the twin is substituted later "
        "(demonstrated by `securecharge targeted`)",
        consequence="A different, chosen reading is billed while the pinned digest still matches",
        severity="Critical",
        weakness="collision",
        replacement="Pin SHA3-256 of the record; authenticate the upload with HMAC-SHA3-256",
        standard="FIPS 202, RFC 2104",
        capability="identical-prefix",
    ),
    RiskItem(
        area="Secret-prefix MAC on configuration or tariff pushes",
        weak_use="tag = H(shared_secret || body) with MD5, SHA-1 or SHA-256",
        threat="Length extension: append data and compute a valid tag without the secret "
        "(demonstrated by `securecharge length-extension`)",
        consequence="An appended tariff or setting is accepted by a lenient parser",
        severity="High",
        weakness="length-extension",
        replacement="HMAC-SHA3-256 (or KMAC256); SHA3-256 prefix-MAC also resists extension",
        standard="RFC 2104, FIPS 202, NIST SP 800-185",
        capability="length-extension",
    ),
    RiskItem(
        area="OCPP message authentication",
        weak_use="No per-message authentication; integrity left to a bare hash",
        threat="Replay or inject messages on the CSMS link",
        consequence="Duplicate or forged sessions, meter fraud, free charging",
        severity="High",
        weakness="keyless-forgery",
        replacement="HMAC-SHA3-256 with a timestamp and a nonce (this project)",
        standard="RFC 2104, OCPP 1.6 Security Whitepaper",
    ),
    RiskItem(
        area="Software / config distribution",
        weak_use="MD5 'fingerprint' published next to a download",
        threat="Identical-prefix or chosen-prefix collision",
        consequence="A tampered package matches the published fingerprint",
        severity="High",
        weakness="collision",
        replacement="SHA-256 or SHA3-256 fingerprints, ideally signed",
        standard="RFC 6151 (MD5 considered harmful)",
        capability="identical-prefix",
    ),
    RiskItem(
        area="TLS / certificate chain",
        weak_use="Legacy certificates with MD5 or SHA-1 signatures",
        threat="Chosen-prefix collision to forge a CA-signed certificate",
        consequence="Impersonation of the CSMS; man-in-the-middle on all chargers",
        severity="Critical",
        weakness="collision",
        replacement="SHA-256+ certificates; reject MD5/SHA-1 signatures",
        standard="RFC 6194 (SHA-1), CA/B Forum baseline requirements",
        capability="chosen-prefix",
    ),
    RiskItem(
        area="Idempotency / dedup keys",
        weak_use="MD5 of a message used as its unique id in logs or a cache",
        threat="Collision forces two different messages to one id",
        consequence="One message masks another; audit and dedup become unreliable",
        severity="Medium",
        weakness="collision",
        replacement="SHA-256 or SHA3-256 as the identifier",
        standard="NIST SP 800-131A",
        capability="identical-prefix",
    ),
    RiskItem(
        area="Stored credential hashing",
        weak_use="MD5 (often unsalted) over RFID idTags or API secrets",
        threat="Precomputed/rainbow-table and brute-force recovery",
        consequence="Credential recovery enabling cloned tags or API access",
        severity="High",
        weakness="keyless-forgery",
        replacement="A password KDF (scrypt/Argon2); HMAC for API keys",
        standard="NIST SP 800-132, OWASP storage guidance",
        capability="low-entropy-guess",
    ),
]

PRACTICAL, COSTLY, INFEASIBLE = "Practical", "Costly", "Infeasible"
HASHES = ("MD5", "SHA-1", "SHA-256", "SHA3-256")

CAPABILITIES: dict[str, str] = {
    "recompute": "Edit a message and recompute its unkeyed digest",
    "identical-prefix": "Prepare two inputs with one digest before the digest is trusted",
    "chosen-prefix": "Make two inputs with different, chosen prefixes share a digest",
    "second-preimage": "Match the digest of an honest input the attacker did not prepare",
    "length-extension": "Extend H(secret || m) to a longer message without the secret",
    "low-entropy-guess": "Recover a short or guessable input from its digest by search",
}

# (feasibility, best published cost) per capability and hash. Literature values.
CAPABILITY_COST: dict[str, dict[str, tuple[str, str]]] = {
    "recompute": {h: (PRACTICAL, "one hash call; no secret involved") for h in HASHES},
    "identical-prefix": {
        "MD5": (PRACTICAL, "~2^16 compressions, seconds on a PC (Stevens 2012); published pair reused here"),
        "SHA-1": (COSTLY, "2^61.2 (Leurent-Peyrin 2020); SHAttered 2017 used ~6,500 CPU-years + 110 GPU-years"),
        "SHA-256": (INFEASIBLE, "no full-round attack; generic birthday bound 2^128"),
        "SHA3-256": (INFEASIBLE, "no full-round attack; generic birthday bound 2^128"),
    },
    "chosen-prefix": {
        "MD5": (
            PRACTICAL,
            "~2^39 compressions, about a day on a quad-core PC (Stevens-Lenstra-de Weger 2012); rogue CA 2009",
        ),
        "SHA-1": (COSTLY, "2^63.4, estimated US$45k of rented GPUs in 2020 (Leurent-Peyrin)"),
        "SHA-256": (INFEASIBLE, "no full-round attack; generic bound 2^128"),
        "SHA3-256": (INFEASIBLE, "no full-round attack; generic bound 2^128"),
    },
    "second-preimage": {
        "MD5": (INFEASIBLE, "best preimage 2^123.4 (Sasaki-Aoki 2009)"),
        "SHA-1": (INFEASIBLE, "generic 2^160"),
        "SHA-256": (INFEASIBLE, "generic 2^256"),
        "SHA3-256": (INFEASIBLE, "generic 2^256"),
    },
    "length-extension": {
        "MD5": (PRACTICAL, "digest is the final chaining value; one compression per appended block"),
        "SHA-1": (PRACTICAL, "digest is the final chaining value; one compression per appended block"),
        "SHA-256": (PRACTICAL, "digest is the final chaining value; one compression per appended block"),
        "SHA3-256": (INFEASIBLE, "512-bit capacity never output; resuming means guessing 1344 state bits"),
    },
    "low-entropy-guess": {h: (PRACTICAL, "fast hash: billions of guesses per second on a GPU") for h in HASHES},
}


@dataclass(frozen=True)
class MatrixRow:
    area: str
    severity: str
    capability: str
    cells: dict[str, tuple[str, str]]  # hash -> (feasibility, cost)
    fixed_by_hash_swap: bool  # infeasible once the digest is SHA3-256
    needs: str  # what closes the row


def matrix(report: RiskSummary | None = None) -> list[MatrixRow]:
    """Feasibility of each inventory row's required capability, per hash."""
    report = report or summary()
    rows = []
    for item in report.sorted_items():
        cells = CAPABILITY_COST[item.capability]
        fixed = cells["SHA3-256"][0] == INFEASIBLE
        needs = (
            "a trusted SHA3-256 digest"
            if fixed
            else "a slow KDF (no hash choice helps)"
            if item.capability == "low-entropy-guess"
            else "a key: HMAC-SHA3-256 or a signature"
        )
        rows.append(MatrixRow(item.area, item.severity, item.capability, dict(cells), fixed, needs))
    return rows


def format_matrix(rows: list[MatrixRow] | None = None) -> str:
    rows = rows or matrix()
    width = max(len(r.area) for r in rows)
    lines = [
        "ATTACK FEASIBILITY BY HASH (best published cost; P=practical C=costly I=infeasible)",
        f"{'Area':<{width}}  {'Capability':<18} " + " ".join(f"{h:<8}" for h in HASHES) + " Closed by",
    ]
    for row in rows:
        marks = " ".join(f"{row.cells[h][0][0]:<8}" for h in HASHES)
        lines.append(f"{row.area:<{width}}  {row.capability:<18} {marks} {row.needs}")
    sha3 = sum(r.fixed_by_hash_swap for r in rows)
    sha2 = sum(r.cells["SHA-256"][0] == INFEASIBLE for r in rows)
    lines += [
        "",
        f"A swap to SHA3-256 closes {sha3} of {len(rows)} rows (SHA-256: {sha2}; the difference is "
        "length extension). The rest need a key or a KDF.",
    ]
    return "\n".join(lines)


REFERENCES: list[str] = [
    "RFC 1321 - The MD5 Message-Digest Algorithm (1992)",
    "Wang & Yu - How to Break MD5 and Other Hash Functions, EUROCRYPT 2005",
    "Stevens, Lenstra & de Weger - Chosen-prefix collisions for MD5 (2007)",
    "RFC 6151 - Updated Security Considerations for MD5 and HMAC-MD5 (2011)",
    "RFC 6194 - Security Considerations for the SHA-1 message digest (2011)",
    "Stevens et al. - The first collision for full SHA-1 (SHAttered, 2017)",
    "Leurent & Peyrin - SHA-1 is a Shambles: chosen-prefix collisions (2020)",
    "FIPS 180-4 - Secure Hash Standard (SHA-1, SHA-2)",
    "FIPS 202 - SHA-3 Standard: Permutation-Based Hash (Keccak)",
    "RFC 2104 - HMAC: Keyed-Hashing for Message Authentication",
    "NIST SP 800-131A Rev.2 - Transitioning the Use of Cryptographic Algorithms",
    "NIST SP 800-185 - SHA-3 Derived Functions (KMAC)",
    "RFC 8785 - JSON Canonicalization Scheme (JCS)",
    "Daum & Lucks - Attacking Hash Functions by Poisoned Messages (2005)",
    "Gebhardt, Illies & Schindler - Single hash collisions for special file formats (2005)",
    "Stevens et al. - Short chosen-prefix collisions for MD5 and a rogue CA (CRYPTO 2009)",
    "Stevens, Lenstra & de Weger - Chosen-prefix collisions for MD5 and applications (IJACT 2012)",
    "Stevens - Attacks on Hash Functions and Applications, PhD thesis, Leiden (2012)",
    "Sasaki & Aoki - Finding preimages in full MD5 faster than exhaustive search (2009)",
    "Bertoni, Daemen, Peeters & Van Assche - Cryptographic sponge functions (2011)",
    "RFC 8032 - Edwards-Curve Digital Signature Algorithm (Ed25519)",
    "NIST SP 800-193 - Platform Firmware Resiliency Guidelines",
    "OCPP 1.6 specification, section DataTransfer (vendor extension, UnknownVendorId)",
]


@dataclass(frozen=True)
class RiskSummary:
    items: list[RiskItem] = field(default_factory=lambda: list(INVENTORY))
    references: list[str] = field(default_factory=lambda: list(REFERENCES))

    def sorted_items(self) -> list[RiskItem]:
        return sorted(self.items, key=lambda i: (SEVERITY_ORDER[i.severity], i.area))

    def by_severity(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for item in self.items:
            counts[item.severity] = counts.get(item.severity, 0) + 1
        return counts


def summary() -> RiskSummary:
    return RiskSummary()


def format_report(report: RiskSummary | None = None) -> str:
    report = report or summary()
    lines = ["MD5 / SHA-1 COLLISION RISK ANALYSIS - Legacy EV CSMS", "=" * 56, ""]
    for item in report.sorted_items():
        lines += [
            f"[{item.severity}] {item.area}  ({item.weakness})",
            f"    weak use   : {item.weak_use}",
            f"    threat     : {item.threat}",
            f"    impact     : {item.consequence}",
            f"    migrate to : {item.replacement}",
            f"    standard   : {item.standard}",
            "",
        ]
    counts = report.by_severity()
    tally = ", ".join(f"{n} {sev}" for sev, n in sorted(counts.items(), key=lambda kv: SEVERITY_ORDER[kv[0]]))
    lines += [f"Totals: {tally}", "", format_matrix(matrix(report)), "", "References:"]
    lines += [f"  - {ref}" for ref in report.references]
    return "\n".join(lines)
