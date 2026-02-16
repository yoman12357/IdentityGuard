"""
IdentityGuard - Password Security Module
==========================================
Checks password strength using:
1. Local entropy calculation (never sent over network)
2. HIBP Pwned Passwords API with k-anonymity (only 5-char SHA-1 prefix sent)
3. Local blacklist of 250k+ common passwords (from aryan-password-checker)

PRIVACY: The full password NEVER leaves your machine.
"""

import hashlib
import math
import os
import string
from dataclasses import dataclass, field
from typing import Optional, Set
import requests

from config import (
    HIBP_PASSWORD_URL,
    REQUEST_TIMEOUT,
    USER_AGENT,
    PASSWORD_ENTROPY,
    BLACKLIST_FILE,
)


# ─── Local Password Blacklist ────────────────────────────────────────────────

_blacklist_cache: Optional[Set[str]] = None


def _load_blacklist() -> Set[str]:
    """Load the 250k common passwords blacklist into a set for O(1) lookup."""
    global _blacklist_cache
    if _blacklist_cache is not None:
        return _blacklist_cache

    _blacklist_cache = set()
    if os.path.exists(BLACKLIST_FILE):
        try:
            with open(BLACKLIST_FILE, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    pw = line.strip()
                    if pw:
                        _blacklist_cache.add(pw.lower())
        except Exception:
            pass  # Graceful fallback if file can't be read

    return _blacklist_cache


@dataclass
class PasswordResult:
    """Complete password analysis result."""
    # Entropy
    entropy_bits: float = 0.0
    strength_label: str = "Unknown"

    # HIBP leak check (k-anonymity)
    is_leaked: bool = False
    leak_count: int = 0
    leak_check_error: Optional[str] = None

    # Local blacklist check
    is_common: bool = False
    blacklist_size: int = 0

    # Overall
    overall_rating: str = "Unknown"
    recommendations: list = field(default_factory=list)

    @property
    def summary(self) -> str:
        parts = []
        parts.append(f"Entropy: {self.entropy_bits:.1f} bits ({self.strength_label})")
        
        if self.is_common:
            parts.append(f"⚠ Found in local blacklist of {self.blacklist_size:,} common passwords!")
        
        if self.is_leaked:
            parts.append(f"⚠ Found {self.leak_count:,} times in known data breaches!")
        elif self.leak_check_error:
            parts.append(f"Could not check online leaks: {self.leak_check_error}")
        else:
            parts.append("✓ Not found in known breach databases.")
        
        return " | ".join(parts)


def check_password(password: str) -> PasswordResult:
    """
    Comprehensive password security check.
    
    1. Calculates entropy (local)
    2. Checks against 250k+ common passwords blacklist (local)
    3. Checks HIBP Pwned Passwords using k-anonymity (only 5-char prefix sent)
    
    Args:
        password: The password to check. NEVER sent over the network.
    
    Returns:
        PasswordResult with all analysis data.
    """
    result = PasswordResult()

    # ── 1. Entropy Calculation (100% Local) ──────────────────────────────
    result.entropy_bits = _calculate_entropy(password)
    result.strength_label = _entropy_label(result.entropy_bits)

    # ── 2. Local Blacklist Check ─────────────────────────────────────────
    blacklist = _load_blacklist()
    result.blacklist_size = len(blacklist)
    result.is_common = password.lower() in blacklist

    # ── 3. HIBP k-Anonymity Check (Only 5-char SHA-1 prefix sent) ───────
    result = _check_hibp_password(password, result)

    # ── 4. Generate Recommendations ──────────────────────────────────────
    result.recommendations = _generate_recommendations(password, result)

    # ── 5. Overall Rating ────────────────────────────────────────────────
    result.overall_rating = _calculate_overall_rating(result)

    return result


def _calculate_entropy(password: str) -> float:
    """
    Calculate Shannon entropy of a password.
    
    Higher entropy = more randomness = harder to crack.
    """
    if not password:
        return 0.0

    # Determine character pool size
    pool_size = 0
    has_lower = any(c in string.ascii_lowercase for c in password)
    has_upper = any(c in string.ascii_uppercase for c in password)
    has_digits = any(c in string.digits for c in password)
    has_special = any(c in string.punctuation for c in password)
    has_space = ' ' in password

    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digits:
        pool_size += 10
    if has_special:
        pool_size += 32
    if has_space:
        pool_size += 1

    if pool_size == 0:
        return 0.0

    # Entropy = length × log2(pool_size)
    entropy = len(password) * math.log2(pool_size)
    return round(entropy, 2)


def _entropy_label(entropy: float) -> str:
    """Map entropy bits to a human-readable strength label."""
    for label, (low, high) in PASSWORD_ENTROPY.items():
        if low <= entropy < high:
            return label.replace("_", " ").title()
    return "Unknown"


def _check_hibp_password(password: str, result: PasswordResult) -> PasswordResult:
    """
    Check password against HIBP Pwned Passwords using k-anonymity.
    
    HOW IT WORKS:
    1. SHA-1 hash the password
    2. Send only the FIRST 5 CHARACTERS of the hash to the API
    3. API returns all hashes starting with those 5 chars
    4. We check LOCALLY if our full hash is in the response
    
    RESULT: The API never sees the actual password or its full hash.
    """
    try:
        # Step 1: SHA-1 hash the password
        sha1_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
        prefix = sha1_hash[:5]     # Sent to API
        suffix = sha1_hash[5:]     # Kept local

        # Step 2: Query HIBP with just the prefix
        url = HIBP_PASSWORD_URL.format(prefix=prefix)
        headers = {"User-Agent": USER_AGENT}
        resp = requests.get(url, headers=headers, timeout=REQUEST_TIMEOUT)

        if resp.status_code != 200:
            result.leak_check_error = f"HIBP API returned status {resp.status_code}"
            return result

        # Step 3: Check locally if our suffix is in the response
        for line in resp.text.splitlines():
            parts = line.strip().split(":")
            if len(parts) == 2:
                hash_suffix, count = parts[0], parts[1]
                if hash_suffix.upper() == suffix:
                    result.is_leaked = True
                    result.leak_count = int(count)
                    break

    except requests.exceptions.Timeout:
        result.leak_check_error = "Request timed out. Try again."
    except requests.exceptions.ConnectionError:
        result.leak_check_error = "No internet connection."
    except requests.exceptions.RequestException as e:
        result.leak_check_error = str(e)

    return result


def _generate_recommendations(password: str, result: PasswordResult) -> list:
    """Generate actionable, plain-English recommendations."""
    recs = []

    if result.is_leaked:
        recs.append(
            "🔴 CRITICAL: This password was found in data breaches! "
            "Change it IMMEDIATELY on all accounts where you use it."
        )

    if result.is_common:
        recs.append(
            "🔴 This password is in the top 250,000 most common passwords. "
            "Attackers try these first in dictionary attacks."
        )

    if result.entropy_bits < 36:
        recs.append(
            "🟡 Your password is too short or too simple. "
            "Use at least 12 characters with a mix of upper/lowercase, numbers, and symbols."
        )

    if len(password) < 12:
        recs.append(
            "🟡 Consider making your password at least 12 characters long. "
            "Longer passwords are exponentially harder to crack."
        )

    has_upper = any(c in string.ascii_uppercase for c in password)
    has_lower = any(c in string.ascii_lowercase for c in password)
    has_digit = any(c in string.digits for c in password)
    has_special = any(c in string.punctuation for c in password)

    if not has_upper:
        recs.append("🟡 Add uppercase letters (A-Z) to increase entropy.")
    if not has_lower:
        recs.append("🟡 Add lowercase letters (a-z) to increase entropy.")
    if not has_digit:
        recs.append("🟡 Add numbers (0-9) to increase entropy.")
    if not has_special:
        recs.append("🟡 Add special characters (!@#$%...) to increase entropy.")

    if not recs:
        recs.append("🟢 Your password looks strong! Keep using unique passwords for each account.")
        recs.append("💡 TIP: Consider using a password manager like Bitwarden (free) to generate and store passwords.")

    return recs


def _calculate_overall_rating(result: PasswordResult) -> str:
    """Calculate a single overall rating for the password."""
    if result.is_leaked or result.is_common:
        return "COMPROMISED"
    
    if result.entropy_bits < 28:
        return "VERY WEAK"
    elif result.entropy_bits < 36:
        return "WEAK"
    elif result.entropy_bits < 60:
        return "FAIR"
    elif result.entropy_bits < 80:
        return "STRONG"
    else:
        return "VERY STRONG"
