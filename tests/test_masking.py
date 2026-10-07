from governance.masking import (
    generalize_dob_to_year,
    hash_deterministic,
    mask_email,
    mask_name,
    mask_phone,
    mask_street_address,
)


def test_mask_email_preserves_domain():
    assert mask_email("jane.doe@example.com") == "j***@example.com"


def test_mask_email_with_subdomain_keeps_domain_intact():
    assert mask_email("bob@mail.example.com") == "b***@mail.example.com"


def test_mask_email_passthrough_when_not_an_email():
    assert mask_email("not-an-email") == "not-an-email"
    assert mask_email("") == ""
    assert mask_email(None) is None


def test_mask_phone_keeps_last_four_digits_only():
    assert mask_phone("(555) 123-4567") == "***-***-4567"


def test_mask_phone_with_too_few_digits_masks_everything():
    assert mask_phone("12") == "***"


def test_mask_name_masks_each_part():
    assert mask_name("Jane Doe") == "J*** D***"
    assert mask_name("Cher") == "C***"


def test_generalize_dob_drops_month_and_day():
    result = generalize_dob_to_year("1990-04-15")
    assert result == "1990"
    assert "-" not in result


def test_mask_street_address_drops_house_number():
    assert mask_street_address("123 Main St") == "Main St"
    assert mask_street_address("123B Oak Avenue") == "Oak Avenue"


def test_hash_deterministic_is_stable_and_salted():
    assert hash_deterministic("42", salt="compliancevault-2026") == hash_deterministic(
        "42", salt="compliancevault-2026"
    )
    assert hash_deterministic("42", salt="a") != hash_deterministic("42", salt="b")
    assert len(hash_deterministic("42", salt="compliancevault-2026")) == 16
