"""
IdentityGuard - Breach Detection Module
========================================
Checks email addresses against the XposedOrNot free API
for known data breaches and paste exposures.
"""

import requests
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any
from config import (
    XPOSEDORNOT_CHECK_URL,
    XPOSEDORNOT_ANALYTICS_URL,
    REQUEST_TIMEOUT,
    USER_AGENT,
)


@dataclass
class BreachDetail:
    """Represents a single data breach."""
    name: str
    domain: str = "Unknown"
    date: str = "Unknown"
    exposed_data: List[str] = field(default_factory=list)
    description: str = ""
    logo: str = ""

    def plain_english(self) -> str:
        """Convert breach data to a human-readable summary."""
        data_str = ", ".join(self.exposed_data[:5]) if self.exposed_data else "unknown data"
        return f"{self.name} ({self.date}): Your {data_str} may have been exposed."


@dataclass
class BreachResult:
    """Complete breach check result for an email."""
    email: str
    breaches_found: bool = False
    breach_count: int = 0
    breaches: List[BreachDetail] = field(default_factory=list)
    pastes_count: int = 0
    exposed_data_classes: List[str] = field(default_factory=list)
    error: Optional[str] = None
    risk_label: str = "Unknown"

    @property
    def summary(self) -> str:
        if self.error:
            return f"Error checking breaches: {self.error}"
        if not self.breaches_found:
            return "No known breaches found for this email. ✓"
        return (
            f"Found in {self.breach_count} breach(es). "
            f"{self.pastes_count} paste(s) detected."
        )


def check_breaches(email: str) -> BreachResult:
    """
    Check if an email has been involved in known data breaches.
    Uses the XposedOrNot free API.
    
    Args:
        email: The email address to check.
    
    Returns:
        BreachResult with all breach information.
    """
    result = BreachResult(email=email)
    headers = {"User-Agent": USER_AGENT}

    # ── Step 1: Quick check if email is exposed ──────────────────────────
    try:
        check_url = XPOSEDORNOT_CHECK_URL.format(email=email)
        resp = requests.get(check_url, headers=headers, timeout=REQUEST_TIMEOUT)

        if resp.status_code == 404:
            result.breaches_found = False
            result.risk_label = "SAFE"
            return result
        elif resp.status_code != 200:
            result.error = f"API returned status {resp.status_code}"
            return result

        # API returns 200 with {"Error":"Not found"} when email is clean
        try:
            check_data = resp.json()
            if isinstance(check_data, dict) and "Error" in check_data:
                result.breaches_found = False
                result.risk_label = "SAFE"
                return result
        except (ValueError, TypeError):
            pass  # Not JSON or unexpected format, continue to analytics

    except requests.exceptions.Timeout:
        result.error = "API request timed out. Try again later."
        return result
    except requests.exceptions.ConnectionError:
        result.error = "Could not connect to breach database. Check your internet."
        return result
    except requests.exceptions.RequestException as e:
        result.error = f"Network error: {str(e)}"
        return result

    # ── Step 2: Get detailed breach analytics ────────────────────────────
    try:
        analytics_url = XPOSEDORNOT_ANALYTICS_URL.format(email=email)
        resp = requests.get(analytics_url, headers=headers, timeout=REQUEST_TIMEOUT)

        if resp.status_code != 200:
            result.breaches_found = True
            result.breach_count = 1
            result.risk_label = "EXPOSED"
            return result

        data = resp.json()

        # Parse the response — guard against None values throughout
        exposed = data.get("ExposedBreaches") if isinstance(data, dict) else None

        if exposed and isinstance(exposed, dict):
            # Get breach details
            breaches_data = exposed.get("breaches_details") or []
            if isinstance(breaches_data, list):
                for breach in breaches_data:
                    if breach:  # Skip None entries
                        detail = _parse_breach_detail(breach)
                        result.breaches.append(detail)

            result.breach_count = len(result.breaches)
            result.breaches_found = result.breach_count > 0

            # Parse exposed data classes
            data_classes = exposed.get("exposed_data")
            if isinstance(data_classes, dict):
                result.exposed_data_classes = list(data_classes.keys())

        # Parse paste info
        pastes = data.get("PastesSummary") if isinstance(data, dict) else None
        if isinstance(pastes, dict):
            result.pastes_count = pastes.get("cnt", 0) or 0
        elif isinstance(pastes, str) and pastes == "Not found in any Pastes":
            result.pastes_count = 0

        # Set risk label
        if result.breach_count == 0:
            result.risk_label = "SAFE"
        elif result.breach_count <= 2:
            result.risk_label = "LOW"
        elif result.breach_count <= 5:
            result.risk_label = "MEDIUM"
        else:
            result.risk_label = "HIGH"

    except (ValueError, KeyError, AttributeError, TypeError) as e:
        # JSON or parsing error — if Step 1 didn't return "Not found",
        # the email might still be exposed, but we can't parse details.
        result.error = f"Could not parse detailed results: {str(e)}"

    except requests.exceptions.RequestException as e:
        result.error = f"Could not fetch details: {str(e)}"

    return result


def _parse_breach_detail(breach: Dict[str, Any]) -> BreachDetail:
    """Parse a single breach entry from the API response."""
    # Handle both possible response formats
    if isinstance(breach, str):
        return BreachDetail(name=breach)

    name = breach.get("breach", breach.get("name", "Unknown Breach"))
    domain = breach.get("domain", "Unknown")
    
    # Parse date - could be in various formats
    date_raw = breach.get("xposed_date", breach.get("date", "Unknown"))
    if isinstance(date_raw, str) and len(date_raw) > 10:
        date_raw = date_raw[:10]  # Trim to YYYY-MM-DD
    
    # Parse exposed data types
    exposed_data_raw = breach.get("xposed_data", breach.get("data_classes", ""))
    if isinstance(exposed_data_raw, str):
        exposed_data = [d.strip() for d in exposed_data_raw.split(";") if d.strip()]
    elif isinstance(exposed_data_raw, list):
        exposed_data = exposed_data_raw
    else:
        exposed_data = []

    logo = breach.get("logo", "")

    detail = BreachDetail(
        name=name,
        domain=domain,
        date=str(date_raw),
        exposed_data=exposed_data,
        logo=logo,
    )
    detail.description = detail.plain_english()
    return detail
