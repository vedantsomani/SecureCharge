"""Targeted substitution with chosen values (published pair + common suffix) and its defences."""

import base64
import hashlib

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from securecharge import firmware, targeted
from securecharge.messages import MessageError


def test_targeted_experiment_headline_numbers():
    result = targeted.run()
    assert result.honest_bill_paise == 15_000 and result.substituted_bill_paise == 120
    assert result.md5_records_equal and result.md5_pinned_accepts_both
    assert not (result.sha1_records_equal or result.sha256_records_equal or result.sha3_records_equal)
    assert not result.sha3_pinned_accepts_substitution
    assert result.sc2_substitution_reason == "BAD_TAG"
    assert not result.full_json_md5_equal  # the collision is in the decoded record, not the JSON
    assert result.record_bytes == targeted.RECORD_LENGTH


@settings(max_examples=40, deadline=None)
@given(st.integers(0, 0x7FFFFFFF), st.integers(0, 0x7FFFFFFF))
def test_any_pair_of_chosen_readings_shares_one_md5(honest, substituted):
    a, b = targeted.build_pair(honest, substituted)
    assert hashlib.md5(a).digest() == hashlib.md5(b).digest()
    assert hashlib.sha3_256(a).digest() != hashlib.sha3_256(b).digest()
    assert (targeted.read_record(a), targeted.read_record(b)) == (honest, substituted)


def test_both_calls_are_schema_valid_and_carry_the_record():
    a, b = targeted.build_pair(60_500, 48_100)
    for record in (a, b):
        call = targeted.make_call(record)
        sample = call.payload["transactionData"][0]["sampledValue"][0]
        assert base64.b64decode(sample["value"]) == record and sample["format"] == "SignedData"
        assert call.payload["meterStop"] == targeted.read_record(record)


def test_selector_bits_are_the_six_published_differences():
    bits = targeted.selector_bits()
    assert len(bits) == 6 and (19, 7, 1, 0) in bits
    assert {offset for offset, *_ in bits} == {19, 45, 59, 83, 109, 123}


def test_pinned_check_rejects_meter_mismatch_and_bad_records():
    a, _ = targeted.build_pair(60_500, 48_100)
    call = targeted.make_call(a)
    pinned = hashlib.md5(a).hexdigest()
    assert targeted.pinned_check_accepts(call, pinned)
    assert not targeted.pinned_check_accepts(call.with_payload({**call.payload, "meterStop": 1}), pinned)
    with pytest.raises(MessageError):
        targeted.read_record(a[:-1])
    with pytest.raises(ValueError):
        targeted.build_pair(-1, 5)


def test_firmware_experiment():
    result = firmware.run()
    assert result.md5_equal and not result.sha3_equal
    assert result.legacy_installs_honest and result.legacy_installs_substituted
    assert (result.honest_reported_wh, result.substituted_reported_wh) == (12_500, 100)
    assert (result.honest_bill_paise, result.substituted_bill_paise) == (15_000, 120)
    assert result.secure_honest == "ACCEPTED"
    assert result.secure_substituted == "DIGEST_MISMATCH"
    assert result.secure_replayed_old_version == "ROLLBACK"


def test_secure_bootloader_rejects_forged_signature_and_wrong_model():
    honest, _ = firmware.build_images()
    key, other = firmware.generate_signing_key(), firmware.generate_signing_key()
    manifest, signature = firmware.sign(key, honest, version=2)
    boot = firmware.SecureBootloader(key.public_key(), installed_version=1)
    assert boot.check(honest, manifest, other.sign(manifest)) == "BAD_SIGNATURE"
    assert boot.check(honest, manifest, signature[:-1] + bytes([signature[-1] ^ 1])) == "BAD_SIGNATURE"
    wrong_model, wrong_sig = firmware.sign(key, honest, version=2, model="OTHER-MODEL")
    assert boot.check(honest, wrong_model, wrong_sig) == "WRONG_MODEL"
    assert boot.install(honest, manifest, signature) == "ACCEPTED" and boot.installed_version == 2


def test_legacy_bootloader_rejects_non_images():
    honest, _ = firmware.build_images()
    assert not firmware.LegacyBootloader(hashlib.md5(b"junk").hexdigest()).accepts(b"junk")
    with pytest.raises(firmware.FirmwareError):
        firmware.build_images(0)
