"""Secret-prefix MACs extend for Merkle-Damgard hashes, not for SHA3-256 or HMAC."""

import hashlib
import hmac

from hypothesis import given, settings
from hypothesis import strategies as st

from securecharge import length_extension as le


def test_report_separates_merkle_damgard_from_sponge():
    rows = {r.algorithm: r for r in le.report()}
    for name in ("MD5", "SHA-1", "SHA-256"):
        row = rows[name]
        assert row.forged_tag_verifies and row.tariff_if_accepted == "1"
        assert row.hidden_state_bits == 0
        assert not row.hmac_forged_tag_verifies
        assert not row.strict_json_parses  # glue bytes break strict JSON: exploitability is format dependent
    sha3 = rows["SHA3-256"]
    assert not sha3.forged_tag_verifies and sha3.tariff_if_accepted is None
    assert sha3.hidden_state_bits == 1344 and not sha3.hmac_forged_tag_verifies


@settings(max_examples=30, deadline=None)
@given(
    st.sampled_from(["md5", "sha1", "sha256"]),
    st.binary(min_size=1, max_size=80),
    st.binary(max_size=150),
    st.binary(min_size=1, max_size=100),
)
def test_extension_holds_for_any_secret_message_and_suffix(algorithm, secret, message, suffix):
    tag = le.prefix_mac(algorithm, secret, message)
    appended, forged = le.extend(algorithm, tag, len(secret), len(message), suffix)
    assert appended.endswith(suffix)
    assert le.verify_prefix_mac(algorithm, secret, message + appended, forged)
    assert not hmac.compare_digest(hmac.digest(secret, message + appended, algorithm), forged)


@settings(max_examples=20, deadline=None)
@given(st.binary(min_size=1, max_size=80), st.binary(max_size=150), st.binary(min_size=1, max_size=40))
def test_sha3_prefix_mac_candidate_never_verifies(secret, message, suffix):
    tag = le.prefix_mac("sha3_256", secret, message)
    appended, candidate = le.extend("sha3_256", tag, len(secret), len(message), suffix)
    assert not le.verify_prefix_mac("sha3_256", secret, message + appended, candidate)


def test_wrong_secret_length_guess_fails():
    tag = le.prefix_mac("sha256", le.DEMO_SECRET, le.LCFG_BODY)
    appended, forged = le.extend("sha256", tag, len(le.DEMO_SECRET) + 1, len(le.LCFG_BODY), le.LCFG_SUFFIX)
    assert not le.verify_prefix_mac("sha256", le.DEMO_SECRET, le.LCFG_BODY + appended, forged)


def test_sponge_resume_with_true_hidden_state_would_work():
    """Control: the SHA3 failure is the hidden capacity, not a bug in resume_guess."""
    from securecharge.hashlab import SHA3_256

    data = b"x" * 10
    lanes = SHA3_256.absorb([0] * 25, data + SHA3_256.pad(len(data)))
    tag = SHA3_256.squeeze(list(lanes), 32)
    glue = SHA3_256.pad(len(data))
    absorbed = SHA3_256.absorb(list(lanes), b"more" + SHA3_256.pad(len(data) + len(glue) + 4))
    assert SHA3_256.squeeze(absorbed, 32) == hashlib.sha3_256(data + glue + b"more").digest()
    assert (
        SHA3_256.resume_guess(tag, b"more", len(data) + len(glue)) != hashlib.sha3_256(data + glue + b"more").digest()
    )


def test_lenient_parser_last_key_wins_and_skips_junk():
    parsed = le.parse_lcfg(b"tariff_paise_per_kwh=1200\n\x80\xff=junk\nunknown=1\ntariff_paise_per_kwh=7\n")
    assert parsed == {"tariff_paise_per_kwh": "7"}
