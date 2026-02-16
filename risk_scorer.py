"""
IdentityGuard - Risk Scoring Engine
=====================================
Calculates a composite Security Health Score (0–100)
based on breach exposure, password strength, and social footprint.

Scoring Philosophy:
  100 = Perfectly safe (no breaches, strong password, low exposure)
    0 = Maximum risk (many breaches, leaked password, high exposure)
"""

from dataclasses import dataclass, field
from typing import List, Optional

from config import (
    BREACH_PENALTY,
    PASSWORD_LEAKED_PENALTY,
    PASSWORD_WEAK_PENALTY,
    SOCIAL_EXPOSURE_PENALTY,
    PASTE_PENALTY,
)


@dataclass
class RiskScore:
    """Composite risk assessment result."""
    score: int = 100  # Start at 100 (safe), deduct points for risks
    level: str = "LOW"  # LOW / MEDIUM / HIGH
    grade: str = "A+"
    breakdown: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)

    @property
    def status_emoji(self) -> str:
        if self.score >= 80:
            return "🟢"
        elif self.score >= 50:
            return "🟡"
        else:
            return "🔴"

    @property
    def status_text(self) -> str:
        if self.score >= 80:
            return "PASS"
        elif self.score >= 50:
            return "WARNING"
        else:
            return "FAIL"


def calculate_risk_score(
    breach_result=None,
    password_result=None,
    social_result=None,
) -> RiskScore:
    """
    Calculate the overall Security Health Score.
    
    Args:
        breach_result: from breach_checker.check_breaches()
        password_result: from password_checker.check_password()
        social_result: from social_checker.check_social_profiles()
    
    Returns:
        RiskScore with score, grade, breakdown, and recommendations.
    """
    risk = RiskScore()
    score = 100

    # ── Breach Penalties ─────────────────────────────────────────────────
    if breach_result:
        if breach_result.breaches_found:
            breach_deduction = min(breach_result.breach_count * BREACH_PENALTY, 50)
            score -= breach_deduction
            risk.breakdown.append(
                f"📧 Found in {breach_result.breach_count} data breach(es): "
                f"-{breach_deduction} points"
            )

            # Paste penalties (capped)
            if breach_result.pastes_count > 0:
                paste_deduction = min(breach_result.pastes_count * PASTE_PENALTY, 15)
                score -= paste_deduction
                risk.breakdown.append(
                    f"📋 Found in {breach_result.pastes_count} paste(s): "
                    f"-{paste_deduction} points"
                )

            # Recommendations based on breaches
            risk.recommendations.append(
                "Change passwords for ALL accounts associated with this email."
            )
            risk.recommendations.append(
                "Enable Two-Factor Authentication (2FA) on every account that supports it."
            )
            
            if breach_result.breach_count >= 5:
                risk.recommendations.append(
                    "Consider using a NEW email address for sensitive accounts "
                    "(banking, primary social media)."
                )
        else:
            risk.breakdown.append("📧 No data breaches found: +0 points (safe)")

    # ── Password Penalties ───────────────────────────────────────────────
    if password_result:
        if password_result.is_leaked:
            score -= PASSWORD_LEAKED_PENALTY
            risk.breakdown.append(
                f"🔑 Password found in {password_result.leak_count:,} breach(es): "
                f"-{PASSWORD_LEAKED_PENALTY} points"
            )
            risk.recommendations.append(
                "IMMEDIATELY change this password everywhere you use it. "
                "Use a unique password for every account."
            )

        if password_result.is_common:
            score -= 10  # Additional penalty for being in the common list
            risk.breakdown.append(
                f"🔑 Password is in top {password_result.blacklist_size:,} common passwords: "
                f"-10 points"
            )

        if password_result.overall_rating in ("VERY WEAK", "WEAK"):
            score -= PASSWORD_WEAK_PENALTY
            risk.breakdown.append(
                f"🔑 Password strength: {password_result.overall_rating}: "
                f"-{PASSWORD_WEAK_PENALTY} points"
            )
            risk.recommendations.append(
                "Create a stronger password: use 12+ characters with uppercase, "
                "lowercase, numbers, and special characters."
            )
        elif password_result.overall_rating in ("STRONG", "VERY STRONG") and not password_result.is_leaked:
            risk.breakdown.append("🔑 Password strength: Good (+0)")

    # ── Social Footprint Penalties ───────────────────────────────────────
    if social_result:
        if social_result.found_count > 0:
            social_deduction = min(
                social_result.found_count * SOCIAL_EXPOSURE_PENALTY, 15
            )
            score -= social_deduction
            risk.breakdown.append(
                f"👤 Found on {social_result.found_count} social platform(s): "
                f"-{social_deduction} points"
            )
            if social_result.found_count >= 4:
                risk.recommendations.append(
                    "High identity linkability detected. Consider using different "
                    "usernames across platforms to reduce correlation."
                )
        else:
            risk.breakdown.append("👤 Low social footprint: +0 points (private)")

    # ── Finalize Score ───────────────────────────────────────────────────
    score = max(0, min(100, score))  # Clamp to 0–100
    risk.score = score
    risk.level = _score_to_level(score)
    risk.grade = _score_to_grade(score)

    # Default recommendation for good scores
    if not risk.recommendations:
        risk.recommendations.append(
            "Your digital security looks good! Keep monitoring periodically."
        )
        risk.recommendations.append(
            "Use a password manager (Bitwarden is free) to maintain unique passwords."
        )

    return risk


def _score_to_level(score: int) -> str:
    """Map score to risk level."""
    if score >= 80:
        return "LOW"
    elif score >= 50:
        return "MEDIUM"
    else:
        return "HIGH"


def _score_to_grade(score: int) -> str:
    """Map score to a letter grade."""
    if score >= 95:
        return "A+"
    elif score >= 90:
        return "A"
    elif score >= 85:
        return "A-"
    elif score >= 80:
        return "B+"
    elif score >= 75:
        return "B"
    elif score >= 70:
        return "B-"
    elif score >= 65:
        return "C+"
    elif score >= 60:
        return "C"
    elif score >= 55:
        return "C-"
    elif score >= 50:
        return "D"
    elif score >= 40:
        return "D-"
    else:
        return "F"
