import pytest

from governance.access_control import (
    UnauthorizedAccessError,
    admin_decrypt_field,
    lookup_customer_unmasked,
    query_as_role,
)


def test_analyst_never_sees_encrypted_or_street_fields(governed_db):
    result = query_as_role(
        "select * from {view} limit 10", role="analyst", user="test_analyst", db_path=governed_db
    )
    assert "ssn_encrypted" not in result.columns
    assert "payment_token_encrypted" not in result.columns
    assert "street_address_masked" not in result.columns
    assert "birth_year" in result.columns


def test_unknown_role_raises(governed_db):
    with pytest.raises(UnauthorizedAccessError):
        query_as_role("select * from {view}", role="super_secret_role", user="attacker", db_path=governed_db)


def test_analyst_view_emails_are_masked(governed_db):
    result = query_as_role(
        "select email_masked from {view} limit 20", role="analyst", user="test_analyst", db_path=governed_db
    )
    assert all("***" in value for value in result["email_masked"])


def test_support_view_adds_street_but_not_ciphertext(governed_db):
    result = query_as_role(
        "select * from {view} limit 10", role="support", user="test_support", db_path=governed_db
    )
    assert "street_address_masked" in result.columns
    assert "ssn_encrypted" not in result.columns
    assert "payment_token_encrypted" not in result.columns


def test_admin_view_exposes_ciphertext_for_logged_access(governed_db):
    result = query_as_role(
        "select * from {view} limit 10", role="admin", user="test_admin", db_path=governed_db
    )
    assert "ssn_encrypted" in result.columns
    assert "payment_token_encrypted" in result.columns


def test_unmasked_lookup_serves_support_with_justification(governed_db):
    record = lookup_customer_unmasked(
        1, role="support", user="test_support", justification="Ticket 4021: delivery failure", db_path=governed_db
    )
    assert record is not None
    assert "@" in record["email"]


def test_unmasked_lookup_requires_role_and_justification(governed_db):
    with pytest.raises(UnauthorizedAccessError):
        lookup_customer_unmasked(1, role="analyst", user="test_analyst", justification="curiosity", db_path=governed_db)
    with pytest.raises(PermissionError):
        lookup_customer_unmasked(1, role="support", user="test_support", justification="   ", db_path=governed_db)


def test_decrypt_rejects_non_admin_and_empty_justification(governed_db):
    with pytest.raises(PermissionError):
        admin_decrypt_field(1, "ssn_encrypted", role="support", user="test_support",
                            justification="just need it", db_path=governed_db)
    with pytest.raises(PermissionError):
        admin_decrypt_field(1, "ssn_encrypted", role="admin", user="test_admin",
                            justification="", db_path=governed_db)


def test_admin_decrypt_round_trips_the_ssn(governed_db):
    decrypted = admin_decrypt_field(1, "ssn_encrypted", role="admin", user="test_admin",
                                    justification="Compliance review CV-2026-01", db_path=governed_db)
    assert decrypted is not None
    assert "-" in decrypted
