"""From-scratch reference implementations of the four hashes in problem statement #18.

Written directly from RFC 1321 (MD5), FIPS 180-4 (SHA-1, SHA-256) and FIPS 202
(Keccak-f[1600], SHA3-256, SHAKE). They expose the internal state that hashlib
hides, which is what the collision and length-extension analyses need:

* MD5, SHA-1 and SHA-256 are Merkle-Damgard: the digest IS the final chaining
  value. Equal chaining values stay equal under any common suffix (why the
  published MD5 collision extends), and a digest can be resumed (length
  extension, see ``securecharge.length_extension``).
* SHA-3 is a sponge: 1600 bits of state, of which only the rate is ever
  exposed. SHA3-256 keeps a 512-bit capacity hidden, so a digest cannot be
  resumed.

Pure Python and slow. Nothing on the security path uses these: SC2 uses
hashlib/hmac. Tests check every function against hashlib and FIPS vectors.
Round constants are derived, not pasted, so a typo cannot hide in a table.
"""

from __future__ import annotations

import hashlib
import math
import random
import struct
from collections.abc import Callable
from dataclasses import dataclass

M32 = 0xFFFFFFFF
M64 = 0xFFFFFFFFFFFFFFFF


def _rotl32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & M32


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & M32


def _rotl64(x: int, n: int) -> int:
    n %= 64
    return ((x << n) | (x >> (64 - n))) & M64 if n else x


def _icbrt(n: int) -> int:
    """Exact integer cube root (floor)."""
    x = 1 << ((n.bit_length() + 2) // 3)
    while True:
        y = (2 * x + n // (x * x)) // 3
        if y >= x:
            break
        x = y
    while x**3 > n:
        x -= 1
    while (x + 1) ** 3 <= n:
        x += 1
    return x


def _primes(count: int) -> list[int]:
    found: list[int] = []
    candidate = 2
    while len(found) < count:
        if all(candidate % p for p in found if p * p <= candidate):
            found.append(candidate)
        candidate += 1
    return found


# ---------------------------------------------------------------- Merkle-Damgard


@dataclass(frozen=True)
class MerkleDamgard:
    """A 64-byte-block Merkle-Damgard hash with its compression function exposed."""

    name: str
    iv: tuple[int, ...]
    byteorder: str  # "little" (MD5) or "big" (SHA-1, SHA-256)
    compress: Callable[[tuple[int, ...], bytes], tuple[int, ...]]
    block_size: int = 64

    @property
    def digest_size(self) -> int:
        return 4 * len(self.iv)

    def padding(self, message_length: int) -> bytes:
        """0x80, zeros, then the 64-bit bit length: total becomes a block multiple."""
        zeros = (self.block_size - 9 - message_length) % self.block_size
        return b"\x80" + b"\x00" * zeros + ((8 * message_length) & M64).to_bytes(8, self.byteorder)

    def encode(self, state: tuple[int, ...]) -> bytes:
        return b"".join(word.to_bytes(4, self.byteorder) for word in state)

    def decode(self, digest: bytes) -> tuple[int, ...]:
        if len(digest) != self.digest_size:
            raise ValueError(f"{self.name} digest must be {self.digest_size} bytes")
        return tuple(int.from_bytes(digest[i : i + 4], self.byteorder) for i in range(0, len(digest), 4))

    def resume(self, state: tuple[int, ...], data: bytes, processed: int) -> bytes:
        """Continue from a chaining value after ``processed`` block-aligned bytes."""
        if processed % self.block_size:
            raise ValueError("resume point must be block aligned")
        message = data + self.padding(processed + len(data))
        for i in range(0, len(message), self.block_size):
            state = self.compress(state, message[i : i + self.block_size])
        return self.encode(state)

    def digest(self, data: bytes) -> bytes:
        return self.resume(self.iv, data, 0)

    def chaining_values(self, data: bytes) -> list[bytes]:
        """Chaining value after each complete block of ``data`` (padding excluded)."""
        state, values = self.iv, []
        for i in range(0, len(data) - len(data) % self.block_size, self.block_size):
            state = self.compress(state, data[i : i + self.block_size])
            values.append(self.encode(state))
        return values


_MD5_SHIFT = [7, 12, 17, 22] * 4 + [5, 9, 14, 20] * 4 + [4, 11, 16, 23] * 4 + [6, 10, 15, 21] * 4
_MD5_K = [int(abs(math.sin(i + 1)) * 2**32) & M32 for i in range(64)]


def _md5_compress(state: tuple[int, ...], block: bytes) -> tuple[int, ...]:
    m = struct.unpack("<16I", block)
    a, b, c, d = state
    for i in range(64):
        if i < 16:
            f, g = (b & c) | (~b & d), i
        elif i < 32:
            f, g = (d & b) | (~d & c), (5 * i + 1) % 16
        elif i < 48:
            f, g = b ^ c ^ d, (3 * i + 5) % 16
        else:
            f, g = c ^ (b | (~d & M32)), (7 * i) % 16
        f = (f + a + _MD5_K[i] + m[g]) & M32
        a, d, c = d, c, b
        b = (b + _rotl32(f, _MD5_SHIFT[i])) & M32
    return tuple((x + y) & M32 for x, y in zip(state, (a, b, c, d)))


def _sha1_compress(state: tuple[int, ...], block: bytes) -> tuple[int, ...]:
    w = list(struct.unpack(">16I", block))
    for t in range(16, 80):
        w.append(_rotl32(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1))
    a, b, c, d, e = state
    for t in range(80):
        if t < 20:
            f, k = (b & c) | (~b & d), 0x5A827999
        elif t < 40:
            f, k = b ^ c ^ d, 0x6ED9EBA1
        elif t < 60:
            f, k = (b & c) | (b & d) | (c & d), 0x8F1BBCDC
        else:
            f, k = b ^ c ^ d, 0xCA62C1D6
        temp = (_rotl32(a, 5) + f + e + k + w[t]) & M32
        a, b, c, d, e = temp, a, _rotl32(b, 30), c, d
    return tuple((x + y) & M32 for x, y in zip(state, (a, b, c, d, e)))


_FIRST_64_PRIMES = _primes(64)
# FIPS 180-4 4.2.2 / 5.3.3: fractional bits of cube / square roots of primes.
_SHA256_K = [_icbrt(p << 96) & M32 for p in _FIRST_64_PRIMES]
_SHA256_IV = tuple(math.isqrt(p << 64) & M32 for p in _FIRST_64_PRIMES[:8])


def _sha256_compress(state: tuple[int, ...], block: bytes) -> tuple[int, ...]:
    w = list(struct.unpack(">16I", block))
    for t in range(16, 64):
        s0 = _rotr32(w[t - 15], 7) ^ _rotr32(w[t - 15], 18) ^ (w[t - 15] >> 3)
        s1 = _rotr32(w[t - 2], 17) ^ _rotr32(w[t - 2], 19) ^ (w[t - 2] >> 10)
        w.append((w[t - 16] + s0 + w[t - 7] + s1) & M32)
    a, b, c, d, e, f, g, h = state
    for t in range(64):
        t1 = h + (_rotr32(e, 6) ^ _rotr32(e, 11) ^ _rotr32(e, 25)) + ((e & f) ^ (~e & g)) + _SHA256_K[t] + w[t]
        t2 = (_rotr32(a, 2) ^ _rotr32(a, 13) ^ _rotr32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & M32, c, b, a, (t1 + t2) & M32
    return tuple((x + y) & M32 for x, y in zip(state, (a, b, c, d, e, f, g, h)))


MD5 = MerkleDamgard("MD5", (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476), "little", _md5_compress)
SHA1 = MerkleDamgard("SHA-1", (0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0), "big", _sha1_compress)
SHA256 = MerkleDamgard("SHA-256", _SHA256_IV, "big", _sha256_compress)
MERKLE_DAMGARD = {"md5": MD5, "sha1": SHA1, "sha256": SHA256}


# ---------------------------------------------------------------- Keccak sponge


def _round_constants() -> list[int]:
    """FIPS 202 Algorithm 5 (rc) and 6 (iota): an 8-bit LFSR, x^8+x^6+x^5+x^4+1."""

    def rc(t: int) -> int:
        r = 1
        for _ in range(t % 255):
            r <<= 1
            if r & 0x100:
                r ^= 0x171
        return r & 1

    return [sum(rc(j + 7 * ir) << ((1 << j) - 1) for j in range(7)) for ir in range(24)]


def _rotation_offsets() -> list[int]:
    """FIPS 202 Algorithm 2 (rho): triangular numbers along the (x, y) -> (y, 2x+3y) walk."""
    offsets = [0] * 25
    x, y = 1, 0
    for t in range(24):
        offsets[x + 5 * y] = ((t + 1) * (t + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5
    return offsets


KECCAK_ROUND_CONSTANTS = _round_constants()
KECCAK_ROTATIONS = _rotation_offsets()


def keccak_f1600(lanes: list[int]) -> list[int]:
    """24 rounds of theta, rho, pi, chi, iota over 25 64-bit lanes (index x + 5y)."""
    a = list(lanes)
    for round_constant in KECCAK_ROUND_CONSTANTS:
        c = [a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        a = [a[i] ^ d[i % 5] for i in range(25)]
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = _rotl64(a[x + 5 * y], KECCAK_ROTATIONS[x + 5 * y])
        a = [b[i] ^ (~b[(i + 1) % 5 + 5 * (i // 5)] & b[(i + 2) % 5 + 5 * (i // 5)]) for i in range(25)]
        a[0] ^= round_constant
    return a


@dataclass(frozen=True)
class Sponge:
    """A Keccak[c] sponge: ``rate`` bytes exposed, ``1600/8 - rate`` hidden."""

    name: str
    rate: int  # bytes
    suffix: int  # domain bits + first pad bit: SHA-3 0x06, SHAKE 0x1F, raw Keccak 0x01
    output: int  # bytes; 0 means caller chooses (XOF)

    @property
    def capacity_bits(self) -> int:
        return 1600 - 8 * self.rate

    def pad(self, length: int) -> bytes:
        """pad10*1 after the domain suffix."""
        q = self.rate - length % self.rate
        pad = bytearray(q)
        pad[0] ^= self.suffix
        pad[-1] ^= 0x80
        return bytes(pad)

    def absorb(self, lanes: list[int], padded: bytes) -> list[int]:
        if len(padded) % self.rate:
            raise ValueError("absorb takes whole rate blocks")
        for i in range(0, len(padded), self.rate):
            block = padded[i : i + self.rate]
            for j in range(self.rate // 8):
                lanes[j] ^= int.from_bytes(block[8 * j : 8 * j + 8], "little")
            lanes = keccak_f1600(lanes)
        return lanes

    def squeeze(self, lanes: list[int], length: int) -> bytes:
        out = b""
        while True:
            out += b"".join(lane.to_bytes(8, "little") for lane in lanes)[: self.rate]
            if len(out) >= length:
                return out[:length]
            lanes = keccak_f1600(lanes)

    def digest(self, data: bytes, length: int | None = None) -> bytes:
        length = length if length is not None else self.output
        if length <= 0:
            raise ValueError("output length required for an XOF")
        return self.squeeze(self.absorb([0] * 25, data + self.pad(len(data))), length)

    def resume_guess(self, digest: bytes, data: bytes, processed: int, hidden_guess: int = 0) -> bytes:
        """Continue from a digest, guessing every state bit the digest does not reveal.

        Only ``len(digest) * 8`` of 1600 bits are known; a wrong guess for the
        rest (2^-1344 chance of being right for SHA3-256) gives an unrelated output.
        """
        if processed % self.rate:
            raise ValueError("resume point must be rate aligned")
        known = [int.from_bytes(digest[8 * i : 8 * i + 8], "little") for i in range(len(digest) // 8)]
        lanes = known + [hidden_guess & M64] * (25 - len(known))
        return self.squeeze(self.absorb(lanes, data + self.pad(processed + len(data))), self.output)

    def absorbed_blocks(self, length: int) -> int:
        return (length + self.rate) // self.rate


SHA3_256 = Sponge("SHA3-256", 136, 0x06, 32)
SHA3_512 = Sponge("SHA3-512", 72, 0x06, 64)
SHAKE128 = Sponge("SHAKE128", 168, 0x1F, 0)
SHAKE256 = Sponge("SHAKE256", 136, 0x1F, 0)
KECCAK_256 = Sponge("Keccak-256 (pre-FIPS)", 136, 0x01, 32)


# ---------------------------------------------------------------- comparisons


def reference_digest(algorithm: str, data: bytes) -> bytes:
    if algorithm in MERKLE_DAMGARD:
        return MERKLE_DAMGARD[algorithm].digest(data)
    if algorithm == "sha3_256":
        return SHA3_256.digest(data)
    raise ValueError(f"unknown algorithm {algorithm!r}")


LABELS = {"md5": "MD5", "sha1": "SHA-1", "sha256": "SHA-256", "sha3_256": "SHA3-256"}


@dataclass(frozen=True)
class Profile:
    algorithm: str
    construction: str
    digest_bits: int
    block_or_rate_bits: int
    hidden_state_bits: int  # state NOT revealed by the digest
    length_extension: bool


def profiles() -> list[Profile]:
    rows = [Profile(LABELS[k], "Merkle-Damgard", 8 * md.digest_size, 512, 0, True) for k, md in MERKLE_DAMGARD.items()]
    rows.append(Profile("SHA3-256", "Sponge (Keccak-f[1600])", 256, 8 * SHA3_256.rate, SHA3_256.capacity_bits, False))
    return rows


def agreement_with_hashlib(samples: int = 64, seed: int = 18) -> dict[str, bool]:
    """Random lengths across block boundaries; the reference must equal hashlib."""
    rng = random.Random(seed)
    lengths = [0, 1, 55, 56, 63, 64, 65, 119, 135, 136, 137, 200] + [rng.randrange(0, 400) for _ in range(samples)]
    inputs = [rng.randbytes(n) for n in lengths]
    return {
        LABELS[name]: all(reference_digest(name, data) == hashlib.new(name, data).digest() for data in inputs)
        for name in LABELS
    }


def avalanche(algorithm: str, trials: int = 200, seed: int = 18, length: int = 64) -> tuple[float, float]:
    """Flip one input bit; return mean and stdev of the fraction of output bits that change."""
    rng = random.Random(seed)
    fractions = []
    for _ in range(trials):
        data = bytearray(rng.randbytes(length))
        before = hashlib.new(algorithm, bytes(data)).digest()
        bit = rng.randrange(8 * length)
        data[bit // 8] ^= 1 << (bit % 8)
        after = hashlib.new(algorithm, bytes(data)).digest()
        changed = sum(bin(x ^ y).count("1") for x, y in zip(before, after))
        fractions.append(changed / (8 * len(before)))
    mean = sum(fractions) / len(fractions)
    stdev = (sum((f - mean) ** 2 for f in fractions) / (len(fractions) - 1)) ** 0.5
    return mean, stdev


def collision_chaining_trace(a: bytes, b: bytes) -> list[tuple[int, str, str]]:
    """MD5 chaining value after each 64-byte block of two inputs: shows WHERE they meet."""
    return [(i + 1, x.hex(), y.hex()) for i, (x, y) in enumerate(zip(MD5.chaining_values(a), MD5.chaining_values(b)))]
