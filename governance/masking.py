"""Irreversible masking transforms for the bronze→silver boundary.

Every function is total: it accepts the value it was given and returns a
string. None and empty values pass through unchanged so the governed table
preserves nulls exactly as the source had them.
"""

import hashlib
import re


def mask_email(email: str | None) -> str | None:
    """user@example.com -> u***@example.com"""
    if not email or "@" not in email:
        return email
    local, domain = email.split("@", 1)
    return f"{local[0]}***@{domain}"


def mask_phone(phone: str | None) -> str | None:
    """Keep only the last four digits: ***-***-1234"""
    if not phone:
        return phone
    digits = re.sub(r"\D", "", phone)
    return f"***-***-{digits[-4:]}" if len(digits) >= 4 else "***"


def mask_name(name: str | None) -> str | None:
    """Jane Doe -> J*** D***"""
    if not name:
        return name
    return " ".join(part[0] + "***" for part in name.split() if part)


def generalize_dob_to_year(dob: str | None) -> str | None:
    """1990-04-15 -> 1990.

    Full birth dates are quasi-identifiers: combined with zip code they
    re-identify people (the classic k-anonymity example). Only the year
    survives the boundary.
    """
    if not dob:
        return dob
    return dob.split("-")[0]


def mask_street_address(address: str | None) -> str | None:
    """Drop the house number, keep the street: 123 Main St -> Main St.

    Street names alone are not specific enough to locate a household.
    """
    if not address:
        return address
    return re.sub(r"^\s*\d+[A-Za-z]?\s+", "", address)


def hash_deterministic(value: str, salt: str) -> str:
    """One-way, salted SHA-256 truncated to 16 hex characters.

    Deterministic on purpose: analysts can join and group on the hash without
    seeing the underlying value. The salt must stay stable across runs —
    changing it invalidates every stored hash.
    """
    return hashlib.sha256((salt + value).encode()).hexdigest()[:16]
