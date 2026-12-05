"""From-scratch MD5 / SHA-1 / SHA-256 / Keccak must equal hashlib and FIPS/RFC vectors."""

import hashlib

from hypothesis import given, settings
from hypothesis import strategies as st

from securecharge import hashlab
from securecharge.collision import COLLISION_A, COLLISION_B, EXPECTED_MD5

KNOWN = {  # RFC 1321 A.5, FIPS 180-4 / 202 example values
    "md5": {b"": "d41d8cd98f00b204e9800998ecf8427e", b"abc": "900150983cd24fb0d6963f7d28e17f72"},
    "sha1": {b"abc": "a9993e364706816aba3e25717850c26c9cd0d89d"},
    "sha256": {b"abc": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
    "sha3_256": {
        b"": "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
        b"abc": "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
    },
}


def test_known_answer_vectors():
    for algorithm, vectors in KNOWN.items():
        for data, digest in vectors.items():
            assert hashlab.reference_digest(algorithm, data).hex() == digest


@settings(max_examples=40, deadline=None)
@given(st.binary(max_size=300))
def test_reference_equals_hashlib(data):
    for algorithm in ("md5", "sha1", "sha256", "sha3_256"):
        assert hashlab.reference_digest(algorithm, data) == hashlib.new(algorithm, data).digest()


def test_block_boundary_lengths_agree():
    assert all(hashlab.agreement_with_hashlib(samples=8).values())


def test_derived_constants_match_the_standards():
    assert hashlab._SHA256_K[0] == 0x428A2F98 and hashlab._SHA256_K[63] == 0xC67178F2
    assert hashlab._SHA256_IV[0] == 0x6A09E667 and hashlab._SHA256_IV[7] == 0x5BE0CD19
    assert hashlab._MD5_K[0] == 0xD76AA478 and hashlab._MD5_K[63] == 0xEB86D391
    assert hashlab.KECCAK_ROUND_CONSTANTS[1] == 0x8082 and hashlab.KECCAK_ROUND_CONSTANTS[23] == 0x8000000080008008
    assert hashlab.KECCAK_ROTATIONS[:5] == [0, 1, 62, 28, 27]


def test_sponge_variants_and_domain_separation():
    assert hashlab.SHA3_512.digest(b"abc") == hashlib.sha3_512(b"abc").digest()
    assert hashlab.SHAKE128.digest(b"abc", 100) == hashlib.shake_128(b"abc").digest(100)
    assert hashlab.SHAKE256.digest(b"x" * 300, 200) == hashlib.shake_256(b"x" * 300).digest(200)
    # Same permutation and rate as SHA3-256, different padding suffix -> different digest.
    keccak = hashlab.KECCAK_256.digest(b"").hex()
    assert keccak == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert keccak != hashlib.sha3_256(b"").hexdigest()


def test_published_pair_meets_inside_md5_after_block_two():
    trace = hashlab.collision_chaining_trace(COLLISION_A, COLLISION_B)
    assert trace[0][1] != trace[0][2]  # block 1: near-collision only
    assert trace[1][1] == trace[1][2]  # block 2: full internal collision
    assert hashlab.MD5.digest(COLLISION_A).hex() == EXPECTED_MD5


@settings(max_examples=25, deadline=None)
@given(st.binary(max_size=200))
def test_any_common_suffix_keeps_the_md5_collision(suffix):
    assert hashlib.md5(COLLISION_A + suffix).digest() == hashlib.md5(COLLISION_B + suffix).digest()
    assert hashlib.sha3_256(COLLISION_A + suffix).digest() != hashlib.sha3_256(COLLISION_B + suffix).digest()


def test_avalanche_is_near_half_for_every_hash():
    for algorithm in ("md5", "sha1", "sha256", "sha3_256"):
        mean, stdev = hashlab.avalanche(algorithm, trials=150)
        assert 0.47 < mean < 0.53 and 0 < stdev < 0.08


def test_profiles_capture_the_structural_difference():
    rows = {p.algorithm: p for p in hashlab.profiles()}
    assert all(
        rows[name].length_extension and rows[name].hidden_state_bits == 0 for name in ("MD5", "SHA-1", "SHA-256")
    )
    assert not rows["SHA3-256"].length_extension and rows["SHA3-256"].hidden_state_bits == 512


def test_resume_requires_block_alignment():
    import pytest

    with pytest.raises(ValueError):
        hashlab.MD5.resume(hashlab.MD5.iv, b"x", 10)
    with pytest.raises(ValueError):
        hashlab.MD5.decode(b"short")
