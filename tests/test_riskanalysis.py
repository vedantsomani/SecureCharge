"""The feasibility matrix is computed from capability costs, and its conclusions hold."""

from securecharge import riskanalysis as ra


def test_every_inventory_item_names_a_known_capability():
    for item in ra.INVENTORY:
        assert item.capability in ra.CAPABILITIES
        assert set(ra.CAPABILITY_COST[item.capability]) == set(ra.HASHES)


def test_matrix_separates_hash_swap_from_keyed_fixes():
    rows = {row.area: row for row in ra.matrix()}
    assert len(rows) == len(ra.INVENTORY)
    assert not rows["StopTransaction integrity"].fixed_by_hash_swap  # recomputation needs a key
    assert not rows["Stored credential hashing"].fixed_by_hash_swap
    assert rows["SignedData meter record pinned by MD5"].fixed_by_hash_swap
    secret_prefix = rows["Secret-prefix MAC on configuration or tariff pushes"]
    assert secret_prefix.cells["SHA-256"][0] == ra.PRACTICAL and secret_prefix.cells["SHA3-256"][0] == ra.INFEASIBLE


def test_sha3_closes_strictly_more_rows_than_sha256():
    rows = ra.matrix()
    sha3 = sum(r.cells["SHA3-256"][0] == ra.INFEASIBLE for r in rows)
    sha2 = sum(r.cells["SHA-256"][0] == ra.INFEASIBLE for r in rows)
    assert sha3 == sha2 + 1
    assert all(r.cells["MD5"][0] == ra.PRACTICAL for r in rows if r.capability != "second-preimage")


def test_text_report_includes_matrix_and_new_references():
    text = ra.format_report()
    assert "ATTACK FEASIBILITY BY HASH" in text and "length extension" in text
    assert any("Poisoned Messages" in ref for ref in ra.REFERENCES)
