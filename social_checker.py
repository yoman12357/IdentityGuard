"""
IdentityGuard - Social Footprint (OSINT) Module
=================================================
Checks if a username is linked to profiles on major platforms
to show potential "Identity Linking" exposure.

Uses HTTP HEAD/GET requests to check for public profile existence.
No external API keys required.
"""

import requests
from dataclasses import dataclass, field
from typing import List, Dict, Optional
from config import SOCIAL_PLATFORMS, REQUEST_TIMEOUT, USER_AGENT


@dataclass
class SocialProfile:
    """A single social media profile result."""
    platform: str
    url: str
    found: bool
    icon: str = ""


@dataclass
class SocialResult:
    """Complete social footprint scan result."""
    username: str
    profiles: List[SocialProfile] = field(default_factory=list)
    found_count: int = 0
    total_checked: int = 0
    error: Optional[str] = None

    @property
    def summary(self) -> str:
        if self.found_count == 0:
            return f"No public profiles found for '{self.username}'."
        return (
            f"Found {self.found_count}/{self.total_checked} platform(s) "
            f"with public profiles for '{self.username}'."
        )

    @property
    def found_platforms(self) -> List[SocialProfile]:
        return [p for p in self.profiles if p.found]



def check_social_profiles(username: str, callback=None) -> SocialResult:
    """
    Check if a username has public profiles on major platforms.
    
    Uses HTTP requests to check if profile URLs return 200 (exists)
    or 404 (not found).

    Args:
        username: The username to check.
        callback: Optional callback(platform_name, found) for progress updates.
    
    Returns:
        SocialResult with all profile check results.
    """
    result = SocialResult(username=username)
    result.total_checked = len(SOCIAL_PLATFORMS)
    
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/120.0.0.0 Safari/537.36"
        )
    }

    for platform_name, config in SOCIAL_PLATFORMS.items():
        url = config["url"].format(username=username)
        icon = config.get("icon", "🌐")
        found = False

        try:
            resp = requests.get(
                url,
                headers=headers,
                timeout=REQUEST_TIMEOUT,
                allow_redirects=True,
            )
            # Most platforms return 200 for existing profiles, 404 for not found
            # Some redirect to a login/home page for non-existent users
            if resp.status_code == 200:
                # Additional checks to avoid false positives
                # Some sites return 200 but show "user not found" page
                content_lower = resp.text.lower() if len(resp.text) < 50000 else resp.text[:50000].lower()
                
                not_found_indicators = [
                    "page not found",
                    "user not found",
                    "this page isn't available",
                    "this account doesn't exist",
                    "sorry, this page",
                    "nothing to see here",
                    "hmm...this page doesn't exist",
                    "the page you were looking for doesn't exist",
                ]
                
                is_false_positive = any(
                    indicator in content_lower 
                    for indicator in not_found_indicators
                )
                
                found = not is_false_positive

        except requests.exceptions.RequestException:
            found = False  # Treat errors as "not found"

        profile = SocialProfile(
            platform=platform_name,
            url=url,
            found=found,
            icon=icon,
        )
        result.profiles.append(profile)

        if found:
            result.found_count += 1

        if callback:
            callback(platform_name, found)

    return result


def extract_username_from_email(email: str) -> str:
    """
    Extract a username from an email address.
    
    Examples:
        "john.doe@gmail.com" → "john.doe"
        "user123@company.org" → "user123"
    """
    if "@" in email:
        return email.split("@")[0]
    return email
