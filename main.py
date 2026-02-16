"""
IdentityGuard – Personal OSINT Audit Tool
============================================
CLI entry point for running security audits.

Features:
  • Breach detection (XposedOrNot free API)
  • Password strength & leak check (HIBP k-anonymity + 250k blacklist)
  • Social footprint OSINT scan
  • Security Health Score (0–100)
  • PDF report generation

Usage:
  python main.py
"""

import sys
import os
import re
import time
import getpass

# Ensure the project directory is in path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from colorama import init as colorama_init
from config import Colors

# Initialize colorama for Windows
colorama_init(autoreset=False)

# ─── Aliases ─────────────────────────────────────────────────────────────────

C = Colors


# ─── UI Helpers ──────────────────────────────────────────────────────────────

def banner():
    """Display the IdentityGuard banner."""
    print(f"\n{C.BANNER}")
    print("  ╔══════════════════════════════════════════════════════════╗")
    print("  ║                                                        ║")
    print("  ║            ██╗██████╗  ███████╗███╗   ██╗              ║")
    print("  ║            ██║██╔══██╗ ██╔════╝████╗  ██║              ║")
    print("  ║            ██║██║  ██║ █████╗  ██╔██╗ ██║              ║")
    print("  ║            ██║██║  ██║ ██╔══╝  ██║╚██╗██║              ║")
    print("  ║            ██║██████╔╝ ███████╗██║ ╚████║              ║")
    print("  ║            ╚═╝╚═════╝  ╚══════╝╚═╝  ╚═══╝              ║")
    print("  ║                                                        ║")
    print("  ║          I D E N T I T Y G U A R D  v1.0               ║")
    print("  ║          Personal OSINT Audit Tool                     ║")
    print("  ║                                                        ║")
    print("  ╚══════════════════════════════════════════════════════════╝")
    print(f"{C.RESET}")
    print(f"  {C.MUTED}Zero-retention • Privacy-first • 100% Free APIs{C.RESET}")
    print(f"  {C.MUTED}Created by Aryan Bokolia{C.RESET}")
    print()


def divider(char="─", width=60):
    """Print a visual divider."""
    print(f"  {C.DIVIDER}{char * width}{C.RESET}")


def section_header(title: str, icon: str = ""):
    """Print a section header."""
    print()
    divider()
    display = f"  {icon}  {title}" if icon else f"  {title}"
    print(f"  {C.HEADER}{display}{C.RESET}")
    divider()


def progress_spinner(message: str, duration: float = 0.0):
    """Show a simple progress indicator."""
    frames = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
    if duration > 0:
        end_time = time.time() + duration
        i = 0
        while time.time() < end_time:
            print(f"\r  {C.INFO}{frames[i % len(frames)]} {message}...{C.RESET}", end="", flush=True)
            time.sleep(0.08)
            i += 1
    else:
        print(f"  {C.INFO}⟳ {message}...{C.RESET}", flush=True)


def print_result(label: str, value: str, color: str = ""):
    """Print a label: value pair."""
    c = color or C.VALUE
    print(f"  {C.LABEL}{label}: {c}{value}{C.RESET}")


def print_status(text: str, status: str = "info"):
    """Print a status message."""
    colors = {
        "safe": C.SAFE,
        "warning": C.WARNING,
        "danger": C.DANGER,
        "info": C.INFO,
    }
    c = colors.get(status, C.INFO)
    print(f"  {c}{text}{C.RESET}")


def validate_email(email: str) -> bool:
    """Basic email validation."""
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return bool(re.match(pattern, email))


# ─── Main Audit Flow ─────────────────────────────────────────────────────────

def run_audit():
    """Run the complete IdentityGuard security audit."""
    banner()

    # ── Step 1: Get Email ────────────────────────────────────────────────
    section_header("Enter Your Email", "📧")
    
    while True:
        email = input(f"  {C.PROMPT}Email address: {C.RESET}").strip()
        if validate_email(email):
            break
        print(f"  {C.DANGER}Invalid email format. Please try again.{C.RESET}")

    print()

    # ── Step 2: Breach Check ─────────────────────────────────────────────
    section_header("Breach Detection Scan", "🔍")
    progress_spinner("Querying breach databases", 0.5)
    
    from breach_checker import check_breaches
    breach_result = check_breaches(email)
    
    print(f"\r  {' ' * 60}", end="\r")  # Clear spinner line
    
    if breach_result.error:
        print_status(f"  ⚠ {breach_result.error}", "warning")
    elif not breach_result.breaches_found:
        print_status("  ✓ No known data breaches found!", "safe")
    else:
        print_status(
            f"  ✗ Found in {breach_result.breach_count} data breach(es)!",
            "danger"
        )
        if breach_result.pastes_count > 0:
            print_status(
                f"  ✗ Found in {breach_result.pastes_count} paste(s)",
                "danger"
            )
        print()
        
        # Show breach details
        for i, breach in enumerate(breach_result.breaches[:10], 1):
            print(f"  {C.DANGER}  {i}. {breach.description or breach.plain_english()}{C.RESET}")
        
        if breach_result.breach_count > 10:
            print(f"  {C.MUTED}  ... and {breach_result.breach_count - 10} more{C.RESET}")

    # ── Step 3: Password Check (Optional) ────────────────────────────────
    password_result = None
    
    print()
    section_header("Password Security Check", "🔑")
    print(f"  {C.MUTED}Your password is checked using k-anonymity — it NEVER{C.RESET}")
    print(f"  {C.MUTED}leaves your machine. Only the first 5 chars of its SHA-1{C.RESET}")
    print(f"  {C.MUTED}hash are sent to the API. Plus checked against 250k+{C.RESET}")
    print(f"  {C.MUTED}common passwords locally.{C.RESET}")
    print()
    
    check_pw = input(f"  {C.PROMPT}Would you like to check a password? (y/n): {C.RESET}").strip().lower()
    
    if check_pw in ("y", "yes"):
        password = getpass.getpass(f"  {C.PROMPT}Enter password (hidden): {C.RESET}")
        
        if password:
            progress_spinner("Analyzing password security", 0.3)
            
            from password_checker import check_password
            password_result = check_password(password)
            
            print(f"\r  {' ' * 60}", end="\r")  # Clear spinner
            print()
            
            # Strength
            if password_result.overall_rating in ("COMPROMISED", "VERY WEAK"):
                rating_color = C.DANGER
            elif password_result.overall_rating in ("WEAK", "FAIR"):
                rating_color = C.WARNING
            else:
                rating_color = C.SAFE
            
            print_result("Overall Rating", password_result.overall_rating, rating_color)
            print_result("Entropy", f"{password_result.entropy_bits:.1f} bits ({password_result.strength_label})")
            
            # Blacklist check
            if password_result.is_common:
                print_status(
                    f"  ✗ Found in top {password_result.blacklist_size:,} common passwords!",
                    "danger"
                )
            else:
                print_status(
                    f"  ✓ Not in top {password_result.blacklist_size:,} common passwords",
                    "safe"
                )
            
            # HIBP check
            if password_result.is_leaked:
                print_status(
                    f"  ✗ Password found {password_result.leak_count:,} times in breach databases!",
                    "danger"
                )
            elif password_result.leak_check_error:
                print_status(f"  ⚠ {password_result.leak_check_error}", "warning")
            else:
                print_status("  ✓ Not found in known breach databases", "safe")
            
            # Recommendations
            print()
            for rec in password_result.recommendations:
                print(f"  {rec}")
            
            # Clear password from memory
            password = None
        else:
            print_status("  No password entered, skipping.", "info")

    # ── Step 4: Social Footprint Scan ────────────────────────────────────
    social_result = None
    
    print()
    section_header("Social Footprint Scan (OSINT)", "👤")
    
    from social_checker import extract_username_from_email
    default_username = extract_username_from_email(email)
    
    username_input = input(
        f"  {C.PROMPT}Username to check [{default_username}]: {C.RESET}"
    ).strip()
    username = username_input if username_input else default_username
    
    print()
    
    from social_checker import check_social_profiles
    
    def social_callback(platform, found):
        if found:
            print(f"  {C.WARNING}  ⚡ {platform}: FOUND{C.RESET}")
        else:
            print(f"  {C.SAFE}  ✓ {platform}: Not found{C.RESET}")
    
    social_result = check_social_profiles(username, callback=social_callback)
    
    print()
    if social_result.found_count > 0:
        print_status(
            f"  Found {social_result.found_count}/{social_result.total_checked} "
            f"platform(s) with public profiles",
            "warning"
        )
    else:
        print_status(
            f"  No public profiles found across {social_result.total_checked} platforms",
            "safe"
        )

    # ── Step 5: Calculate Risk Score ──────────────────────────────────────
    print()
    section_header("Security Health Score", "📊")
    
    from risk_scorer import calculate_risk_score
    risk = calculate_risk_score(breach_result, password_result, social_result)
    
    # Animated score reveal
    print()
    score_color = C.score_color(risk.score)
    
    print(f"  {score_color}╔══════════════════════════════════════╗{C.RESET}")
    print(f"  {score_color}║                                      ║{C.RESET}")
    print(f"  {score_color}║    SECURITY SCORE:  {risk.score:>3}/100            ║{C.RESET}")
    print(f"  {score_color}║    GRADE:           {risk.grade:<5}             ║{C.RESET}")
    print(f"  {score_color}║    STATUS:          {risk.status_text:<8}          ║{C.RESET}")
    print(f"  {score_color}║    RISK LEVEL:      {risk.level:<8}          ║{C.RESET}")
    print(f"  {score_color}║                                      ║{C.RESET}")
    print(f"  {score_color}╚══════════════════════════════════════╝{C.RESET}")
    
    # Breakdown
    print()
    print(f"  {C.LABEL}Score Breakdown:{C.RESET}")
    for item in risk.breakdown:
        print(f"    {item}")
    
    # Recommendations
    print()
    print(f"  {C.LABEL}Recommendations:{C.RESET}")
    for i, rec in enumerate(risk.recommendations, 1):
        print(f"    {i}. {rec}")

    # ── Step 6: Generate PDF Report ──────────────────────────────────────
    print()
    section_header("PDF Report Generation", "📄")
    
    gen_pdf = input(f"  {C.PROMPT}Generate PDF report? (y/n): {C.RESET}").strip().lower()
    
    if gen_pdf in ("y", "yes"):
        progress_spinner("Generating PDF report", 0.5)
        
        from report_generator import generate_report
        filepath = generate_report(
            email=email,
            breach_result=breach_result,
            password_result=password_result,
            social_result=social_result,
            risk_score=risk,
        )
        
        print(f"\r  {' ' * 60}", end="\r")
        print_status(f"  ✓ Report saved to: {filepath}", "safe")
    else:
        print_status("  Skipped PDF generation.", "info")

    # ── Farewell ─────────────────────────────────────────────────────────
    print()
    divider("═")
    print(f"  {C.ACCENT}Thank you for using IdentityGuard!{C.RESET}")
    print(f"  {C.MUTED}No data was stored. Stay safe online.{C.RESET}")
    print(f"  {C.MUTED}Created by Aryan Bokolia • aryan-password-checker (npm){C.RESET}")
    divider("═")
    print()


# ─── Entry Point ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    try:
        run_audit()
    except KeyboardInterrupt:
        print(f"\n\n  {C.WARNING}Audit cancelled by user.{C.RESET}\n")
        sys.exit(0)
    except Exception as e:
        print(f"\n  {C.DANGER}Unexpected error: {e}{C.RESET}")
        print(f"  {C.MUTED}Please report this issue.{C.RESET}\n")
        sys.exit(1)
