"""
IdentityGuard - PDF Report Generator
======================================
Generates professional Security Health Reports as PDFs.
Uses fpdf2 (pure Python, no external dependencies).

Report includes:
  1. Header with branding and date
  2. Risk Score badge (color-coded)
  3. Breach summary in plain English
  4. Password health analysis
  5. Social footprint findings
  6. Actionable recommendations
  7. Legal disclaimer
"""

import os
from datetime import datetime
from fpdf import FPDF
from config import PDFStyle, REPORTS_DIR


class SecurityReport(FPDF):
    """Custom PDF with branded header/footer."""

    def __init__(self):
        super().__init__()
        self.set_auto_page_break(auto=True, margin=20)

    def header(self):
        # Top accent bar
        self.set_fill_color(*PDFStyle.PRIMARY)
        self.rect(0, 0, 210, 8, "F")
        
        # Title
        self.set_y(12)
        self.set_font("Helvetica", "B", PDFStyle.TITLE_SIZE)
        self.set_text_color(*PDFStyle.SECONDARY)
        self.cell(0, 12, "IdentityGuard", align="C", new_x="LMARGIN", new_y="NEXT")
        
        # Subtitle
        self.set_font("Helvetica", "", 10)
        self.set_text_color(120, 120, 120)
        self.cell(0, 6, "Security Health Report", align="C", new_x="LMARGIN", new_y="NEXT")
        self.ln(4)

    def footer(self):
        self.set_y(-15)
        self.set_font("Helvetica", "I", PDFStyle.SMALL_SIZE)
        self.set_text_color(150, 150, 150)
        self.cell(0, 8, f"Page {self.page_no()}/{{nb}}", align="C")

    def section_title(self, title: str, icon: str = ""):
        """Add a styled section heading."""
        self.ln(6)
        self.set_fill_color(*PDFStyle.PRIMARY)
        self.rect(self.l_margin, self.get_y(), 3, 8, "F")
        self.set_x(self.l_margin + 6)
        self.set_font("Helvetica", "B", PDFStyle.HEADING_SIZE)
        self.set_text_color(*PDFStyle.SECONDARY)
        display_title = f"{icon}  {title}" if icon else title
        self.cell(0, 8, display_title, new_x="LMARGIN", new_y="NEXT")
        self.ln(3)

    def body_text(self, text: str):
        """Add body text."""
        self.set_font("Helvetica", "", PDFStyle.BODY_SIZE)
        self.set_text_color(*PDFStyle.TEXT_COLOR)
        self.multi_cell(0, 6, text)
        self.ln(2)

    def bullet_point(self, text: str, color=None):
        """Add a bullet point item."""
        self.set_font("Helvetica", "", PDFStyle.BODY_SIZE)
        if color:
            self.set_text_color(*color)
        else:
            self.set_text_color(*PDFStyle.TEXT_COLOR)
        
        x = self.get_x()
        self.set_x(x + 6)
        self.multi_cell(PDFStyle.PAGE_WIDTH - 12, 6, f"  {text}")
        self.ln(1)

    def info_box(self, text: str, bg_color=None, text_color=None):
        """Add a highlighted info box."""
        bg = bg_color or PDFStyle.LIGHT_BG
        txt = text_color or PDFStyle.TEXT_COLOR
        
        self.set_fill_color(*bg)
        self.set_text_color(*txt)
        self.set_font("Helvetica", "", PDFStyle.BODY_SIZE)
        
        y_start = self.get_y()
        self.set_x(self.l_margin + 4)
        self.multi_cell(PDFStyle.PAGE_WIDTH - 8, 6, text, fill=True)
        self.ln(3)


def generate_report(
    email: str,
    breach_result=None,
    password_result=None,
    social_result=None,
    risk_score=None,
) -> str:
    """
    Generate a complete Security Health Report as PDF.
    
    Args:
        email: The email address that was audited.
        breach_result: BreachResult from breach_checker.
        password_result: PasswordResult from password_checker.
        social_result: SocialResult from social_checker.
        risk_score: RiskScore from risk_scorer.
    
    Returns:
        str: File path to the generated PDF.
    """
    pdf = SecurityReport()
    pdf.alias_nb_pages()
    pdf.add_page()

    # ── Report Meta Info ─────────────────────────────────────────────────
    now = datetime.now()
    pdf.set_font("Helvetica", "", PDFStyle.SMALL_SIZE)
    pdf.set_text_color(120, 120, 120)
    pdf.cell(0, 5, f"Generated: {now.strftime('%B %d, %Y at %I:%M %p')}", align="R", new_x="LMARGIN", new_y="NEXT")
    pdf.cell(0, 5, f"Subject: {_mask_email(email)}", align="R", new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)

    # ── 1. Risk Score Badge ──────────────────────────────────────────────
    if risk_score:
        _add_risk_score_section(pdf, risk_score)

    # ── 2. Breach Summary ────────────────────────────────────────────────
    if breach_result:
        _add_breach_section(pdf, breach_result)

    # ── 3. Password Health ───────────────────────────────────────────────
    if password_result:
        _add_password_section(pdf, password_result)

    # ── 4. Social Footprint ──────────────────────────────────────────────
    if social_result:
        _add_social_section(pdf, social_result)

    # ── 5. Recommendations ───────────────────────────────────────────────
    if risk_score and risk_score.recommendations:
        _add_recommendations_section(pdf, risk_score)

    # ── 6. Score Breakdown ───────────────────────────────────────────────
    if risk_score and risk_score.breakdown:
        _add_breakdown_section(pdf, risk_score)

    # ── 7. Disclaimer ────────────────────────────────────────────────────
    _add_disclaimer(pdf)

    # ── Save PDF ─────────────────────────────────────────────────────────
    sanitized_email = email.replace("@", "_at_").replace(".", "_")
    filename = f"report_{now.strftime('%Y-%m-%d')}_{sanitized_email}.pdf"
    filepath = os.path.join(REPORTS_DIR, filename)
    
    os.makedirs(REPORTS_DIR, exist_ok=True)
    pdf.output(filepath)
    
    return filepath


def _mask_email(email: str) -> str:
    """Partially mask email for privacy in the report."""
    if "@" not in email:
        return email
    local, domain = email.split("@", 1)
    if len(local) <= 3:
        masked = local[0] + "***"
    else:
        masked = local[:2] + "***" + local[-1]
    return f"{masked}@{domain}"


def _add_risk_score_section(pdf: SecurityReport, risk_score):
    """Add the prominent risk score display."""
    # Background box
    if risk_score.score >= 80:
        badge_color = PDFStyle.SAFE_COLOR
        status = "PASS"
    elif risk_score.score >= 50:
        badge_color = PDFStyle.WARNING_COLOR
        status = "WARNING"
    else:
        badge_color = PDFStyle.DANGER_COLOR
        status = "FAIL"

    # Score box
    y = pdf.get_y()
    pdf.set_fill_color(*badge_color)
    pdf.rect(pdf.l_margin, y, PDFStyle.PAGE_WIDTH, 30, "F")

    # Score number
    pdf.set_xy(pdf.l_margin + 10, y + 3)
    pdf.set_font("Helvetica", "B", 28)
    pdf.set_text_color(*PDFStyle.WHITE)
    pdf.cell(40, 24, f"{risk_score.score}/100", align="L")

    # Grade
    pdf.set_xy(pdf.l_margin + 60, y + 3)
    pdf.set_font("Helvetica", "B", 24)
    pdf.cell(30, 24, f"Grade: {risk_score.grade}", align="L")

    # Status
    pdf.set_xy(pdf.l_margin + 120, y + 3)
    pdf.set_font("Helvetica", "B", 22)
    pdf.cell(60, 24, status, align="R")

    pdf.set_y(y + 34)
    pdf.ln(2)


def _add_breach_section(pdf: SecurityReport, breach_result):
    """Add breach findings section."""
    pdf.section_title("Data Breach Exposure", "")

    if not breach_result.breaches_found:
        pdf.info_box(
            "No known data breaches found for this email address.",
            bg_color=(232, 245, 233),
            text_color=PDFStyle.SAFE_COLOR,
        )
        return

    pdf.body_text(
        f"This email was found in {breach_result.breach_count} known data breach(es)."
    )

    if breach_result.pastes_count > 0:
        pdf.body_text(
            f"Additionally, {breach_result.pastes_count} paste(s) containing this "
            f"email have been detected."
        )

    # List breaches
    for breach in breach_result.breaches[:15]:  # Cap at 15 for readability
        pdf.bullet_point(
            breach.description or breach.plain_english(),
            color=PDFStyle.DANGER_COLOR,
        )

    if breach_result.breach_count > 15:
        pdf.body_text(
            f"... and {breach_result.breach_count - 15} more breaches. "
            f"See full list online."
        )


def _add_password_section(pdf: SecurityReport, password_result):
    """Add password health section."""
    pdf.section_title("Password Health", "")

    # Strength bar visualization
    strength_text = (
        f"Strength: {password_result.overall_rating} "
        f"(Entropy: {password_result.entropy_bits:.1f} bits)"
    )
    
    if password_result.overall_rating in ("COMPROMISED", "VERY WEAK"):
        color = PDFStyle.DANGER_COLOR
    elif password_result.overall_rating in ("WEAK", "FAIR"):
        color = PDFStyle.WARNING_COLOR
    else:
        color = PDFStyle.SAFE_COLOR

    pdf.set_font("Helvetica", "B", PDFStyle.SUBHEADING_SIZE)
    pdf.set_text_color(*color)
    pdf.cell(0, 8, strength_text, new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)

    # Entropy bar
    y = pdf.get_y()
    bar_width = min(password_result.entropy_bits / 100 * PDFStyle.PAGE_WIDTH, PDFStyle.PAGE_WIDTH)
    pdf.set_fill_color(230, 230, 230)
    pdf.rect(pdf.l_margin, y, PDFStyle.PAGE_WIDTH, 5, "F")
    pdf.set_fill_color(*color)
    pdf.rect(pdf.l_margin, y, max(bar_width, 2), 5, "F")
    pdf.set_y(y + 8)

    if password_result.is_leaked:
        pdf.info_box(
            f"WARNING: This password was found {password_result.leak_count:,} times "
            f"in known data breaches! Change it immediately.",
            bg_color=(253, 237, 236),
            text_color=PDFStyle.DANGER_COLOR,
        )

    if password_result.is_common:
        pdf.info_box(
            f"WARNING: This password is in the top {password_result.blacklist_size:,} "
            f"most commonly used passwords.",
            bg_color=(253, 237, 236),
            text_color=PDFStyle.DANGER_COLOR,
        )

    if not password_result.is_leaked and not password_result.is_common:
        pdf.info_box(
            "This password was NOT found in known breach databases.",
            bg_color=(232, 245, 233),
            text_color=PDFStyle.SAFE_COLOR,
        )

    # Password recommendations
    for rec in password_result.recommendations:
        clean_rec = rec.replace("🔴 ", "").replace("🟡 ", "").replace("🟢 ", "").replace("💡 ", "")
        pdf.bullet_point(clean_rec)


def _add_social_section(pdf: SecurityReport, social_result):
    """Add social footprint section."""
    pdf.section_title("Social Footprint (Identity Linking)", "")

    pdf.body_text(
        f"Checked {social_result.total_checked} platforms for username "
        f"'{social_result.username}'. "
        f"Found {social_result.found_count} public profile(s)."
    )

    if social_result.found_count > 0:
        pdf.body_text(
            "Public profiles make it easier for attackers to correlate your "
            "identity across platforms (identity linking)."
        )

    for profile in social_result.profiles:
        if profile.found:
            pdf.bullet_point(
                f"{profile.platform}: FOUND  -  {profile.url}",
                color=PDFStyle.WARNING_COLOR,
            )
        else:
            pdf.bullet_point(
                f"{profile.platform}: Not found",
                color=PDFStyle.SAFE_COLOR,
            )


def _add_recommendations_section(pdf: SecurityReport, risk_score):
    """Add actionable recommendations section."""
    pdf.section_title("Recommendations", "")

    for i, rec in enumerate(risk_score.recommendations, 1):
        pdf.bullet_point(f"{i}. {rec}")


def _add_breakdown_section(pdf: SecurityReport, risk_score):
    """Add score breakdown section."""
    pdf.section_title("Score Breakdown", "")

    for item in risk_score.breakdown:
        clean = item.replace("📧 ", "").replace("🔑 ", "").replace("👤 ", "").replace("📋 ", "")
        pdf.bullet_point(clean)


def _add_disclaimer(pdf: SecurityReport):
    """Add legal/educational disclaimer."""
    pdf.ln(8)
    pdf.set_draw_color(200, 200, 200)
    pdf.line(pdf.l_margin, pdf.get_y(), pdf.l_margin + PDFStyle.PAGE_WIDTH, pdf.get_y())
    pdf.ln(4)

    pdf.set_font("Helvetica", "I", PDFStyle.SMALL_SIZE)
    pdf.set_text_color(130, 130, 130)
    disclaimer = (
        "DISCLAIMER: This report is generated by IdentityGuard, an educational security "
        "auditing tool. The results are based on publicly available data and may not "
        "represent a complete picture of your digital exposure. This tool does NOT "
        "guarantee safety and should be used alongside other security practices. "
        "No personal data was stored or transmitted beyond what was needed for the API queries. "
        "Password checks use k-anonymity — your full password was never sent over the network. "
        f"Report generated on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}."
    )
    pdf.multi_cell(0, 4, disclaimer)
