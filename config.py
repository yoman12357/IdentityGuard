"""
IdentityGuard - Configuration & Constants
==========================================
Central configuration for API endpoints, scoring thresholds,
color schemes, and PDF styling.
"""

import os
from colorama import Fore, Style, Back

# ─── API Endpoints (All Free, No API Key Required) ───────────────────────────

# XposedOrNot – Free breach checking API
XPOSEDORNOT_CHECK_URL = "https://api.xposedornot.com/v1/check-email/{email}"
XPOSEDORNOT_ANALYTICS_URL = "https://api.xposedornot.com/v1/breach-analytics?email={email}"
XPOSEDORNOT_BREACHES_URL = "https://api.xposedornot.com/v1/breaches"

# HIBP Pwned Passwords – Free k-anonymity password check
HIBP_PASSWORD_URL = "https://api.pwnedpasswords.com/range/{prefix}"

# Request settings
REQUEST_TIMEOUT = 15  # seconds
USER_AGENT = "IdentityGuard-OSINT-Auditor/1.0"

# ─── Risk Score Configuration ────────────────────────────────────────────────

RISK_THRESHOLDS = {
    "LOW":    (80, 100),  # Score 80–100 → Low Risk (Safe)
    "MEDIUM": (50, 79),   # Score 50–79  → Medium Risk (Warning)
    "HIGH":   (0, 49),    # Score 0–49   → High Risk (Danger)
}

# Scoring weights
BREACH_PENALTY = 8           # Points deducted per breach
PASSWORD_LEAKED_PENALTY = 25  # Points for password found in leaks
PASSWORD_WEAK_PENALTY = 15    # Points for weak password
SOCIAL_EXPOSURE_PENALTY = 3   # Points per social platform found
PASTE_PENALTY = 5             # Points per paste found (max 15)

# ─── CLI Color Scheme ────────────────────────────────────────────────────────

class Colors:
    """Premium color scheme for CLI output."""
    # Status colors
    SAFE = Fore.GREEN + Style.BRIGHT
    WARNING = Fore.YELLOW + Style.BRIGHT
    DANGER = Fore.RED + Style.BRIGHT
    INFO = Fore.CYAN + Style.BRIGHT
    ACCENT = Fore.MAGENTA + Style.BRIGHT
    MUTED = Fore.WHITE + Style.DIM

    # UI elements
    HEADER = Fore.CYAN + Style.BRIGHT
    BANNER = Fore.MAGENTA + Style.BRIGHT
    PROMPT = Fore.GREEN + Style.BRIGHT
    DIVIDER = Fore.WHITE + Style.DIM
    LABEL = Fore.WHITE + Style.BRIGHT
    VALUE = Fore.YELLOW
    
    # Reset
    RESET = Style.RESET_ALL

    # Score colors
    @staticmethod
    def score_color(score: int) -> str:
        if score >= 80:
            return Colors.SAFE
        elif score >= 50:
            return Colors.WARNING
        else:
            return Colors.DANGER

    @staticmethod
    def risk_label(score: int) -> str:
        if score >= 80:
            return f"{Colors.SAFE}LOW RISK ✓{Colors.RESET}"
        elif score >= 50:
            return f"{Colors.WARNING}MEDIUM RISK ⚠{Colors.RESET}"
        else:
            return f"{Colors.DANGER}HIGH RISK ✗{Colors.RESET}"


# ─── PDF Styling ─────────────────────────────────────────────────────────────

class PDFStyle:
    """PDF report styling constants."""
    # Page
    PAGE_WIDTH = 190  # mm (A4 - margins)
    MARGIN = 10

    # Colors (RGB tuples)
    PRIMARY = (41, 128, 185)      # Steel blue
    SECONDARY = (44, 62, 80)       # Dark blue-gray
    ACCENT = (142, 68, 173)        # Purple
    SAFE_COLOR = (39, 174, 96)     # Green
    WARNING_COLOR = (243, 156, 18) # Orange
    DANGER_COLOR = (231, 76, 60)   # Red
    TEXT_COLOR = (33, 33, 33)      # Near black
    LIGHT_BG = (245, 248, 250)     # Light gray-blue
    WHITE = (255, 255, 255)
    
    # Font sizes
    TITLE_SIZE = 22
    HEADING_SIZE = 14
    SUBHEADING_SIZE = 11
    BODY_SIZE = 10
    SMALL_SIZE = 8


# ─── Social Platforms Configuration ──────────────────────────────────────────

SOCIAL_PLATFORMS = {
    "GitHub": {
        "url": "https://github.com/{username}",
        "icon": "🐙",
    },
    "Twitter/X": {
        "url": "https://x.com/{username}",
        "icon": "🐦",
    },
    "Instagram": {
        "url": "https://www.instagram.com/{username}/",
        "icon": "📸",
    },
    "Reddit": {
        "url": "https://www.reddit.com/user/{username}",
        "icon": "🤖",
    },
    "Pinterest": {
        "url": "https://www.pinterest.com/{username}/",
        "icon": "📌",
    },
    "GitLab": {
        "url": "https://gitlab.com/{username}",
        "icon": "🦊",
    },
    "Medium": {
        "url": "https://medium.com/@{username}",
        "icon": "📝",
    },
}

# ─── Password Strength Thresholds ────────────────────────────────────────────

PASSWORD_ENTROPY = {
    "VERY_WEAK": (0, 28),
    "WEAK": (28, 36),
    "FAIR": (36, 60),
    "STRONG": (60, 80),
    "VERY_STRONG": (80, float("inf")),
}

# ─── File Paths ──────────────────────────────────────────────────────────────

PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
BLACKLIST_FILE = os.path.join(PROJECT_DIR, "data", "common_passwords.txt")
REPORTS_DIR = os.path.join(PROJECT_DIR, "reports")

# Ensure reports directory exists
os.makedirs(REPORTS_DIR, exist_ok=True)
