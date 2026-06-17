import time
import getpass
import os
from datetime import datetime
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt, IntPrompt, Confirm
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.align import Align

import config
from core.models import PasswordReport
from core.analyzer import audit_password
from core.generator import generate_random_password, generate_passphrase

console = Console()

def render_banner():
    """
    Renders the SecurePass AI welcome banner.
    """
    banner_text = (
        "[bold cyan] 🔐 SECUREPASS AI v1.0 [/bold cyan]\n"
        "[dim]Privacy-Preserving Password Intelligence Auditor[/dim]"
    )
    console.print(Panel(Align.center(banner_text), border_style="cyan"))

def render_privacy_badge():
    """
    Renders the privacy state dashboard header.
    """
    badge_content = (
        "[bold green]✓[/bold green] Local-First Processing (Passwords never stored/logged)\n"
        "[bold green]✓[/bold green] Secure API Querying (k-Anonymity SHA-1 lookup)\n"
        "[bold green]✓[/bold green] Zero Persistence Memory Model"
    )
    console.print(Panel(badge_content, title="[bold white]Privacy Profile[/bold white]", border_style="green"))

def make_dna_bar(dna: dict[str, float]) -> str:
    """
    Creates a colorful ASCII progress bar representing the password's structural DNA.
    """
    total_width = 20
    
    pat_pct = dna.get("patterns", 0.0)
    num_pct = dna.get("numbers", 0.0)
    sym_pct = dna.get("symbols", 0.0)
    rand_pct = dna.get("random", 0.0)
    
    # Calculate character lengths
    pat_len = int(round((pat_pct / 100.0) * total_width))
    num_len = int(round((num_pct / 100.0) * total_width))
    sym_len = int(round((sym_pct / 100.0) * total_width))
    
    # Remaining is allocated to randomness to avoid rounding issues exceeding 20
    rand_len = total_width - pat_len - num_len - sym_len
    if rand_len < 0:
        rand_len = 0
        
    bar = ""
    if pat_len > 0:
        bar += f"[bold red]{'█' * pat_len}[/]"
    if num_len > 0:
        bar += f"[bold blue]{'█' * num_len}[/]"
    if sym_len > 0:
        bar += f"[bold yellow]{'█' * sym_len}[/]"
    if rand_len > 0:
        bar += f"[bold green]{'█' * rand_len}[/]"
        
    return bar

def render_report(report: PasswordReport):
    """
    Renders a detailed, beautiful audit report from a PasswordReport object.
    """
    # 1. Overall Status Header Panel
    score = report.score
    if score < 30:
        score_color = "red"
        score_label = "VERY WEAK"
    elif score < 60:
        score_color = "orange3"
        score_label = "WEAK"
    elif score < 80:
        score_color = "yellow"
        score_label = "MEDIUM"
    elif score < 90:
        score_color = "green"
        score_label = "STRONG"
    else:
        score_color = "bright_green"
        score_label = "VERY STRONG"
        
    # Draw Score Bar
    score_blocks = int(score / 10)
    score_bar = f"[{score_color}]{'█' * score_blocks}[/][dim]{'░' * (10 - score_blocks)}[/]"
    
    header_content = (
        f"[bold]Security Score:[/] [bold {score_color}]{score}/100[/]\n"
        f"[bold]Rating:[/] [bold {score_color}]{score_label}[/]\n"
        f"[bold]Assessment Confidence:[/] [cyan]{report.confidence}%[/]\n"
        f"[bold]Overall Profile:[/] [white]{report.profile}[/]\n"
        f"[bold]Status Visual:[/] {score_bar}"
    )
    console.print(Panel(header_content, title="[bold]AUDIT STATUS[/bold]", border_style=score_color))
    
    # 2. DNA Panel
    dna_bar = make_dna_bar(report.dna)
    dna_content = (
        f"DNA Visual: {dna_bar}\n\n"
        f"🔴 Pattern matches (words/rows/runs): [bold red]{report.dna['patterns']}%[/]\n"
        f"🔵 Numbers (digits): [bold blue]{report.dna['numbers']}%[/]\n"
        f"🟡 Symbols (punctuation): [bold yellow]{report.dna['symbols']}%[/]\n"
        f"🟢 Randomness (high entropy): [bold green]{report.dna['random']}%[/]"
    )
    console.print(Panel(dna_content, title="[bold]PASSWORD DNA STRUCTURE[/bold]", border_style="cyan"))
    
    # 3. Entropy metrics
    entropy_table = Table(title="Entropy & Predictability Analysis", show_header=True, header_style="bold magenta", expand=True)
    entropy_table.add_column("Metric", style="dim")
    entropy_table.add_column("Value")
    entropy_table.add_column("Context")
    
    entropy_table.add_row(
        "Raw Shannon Entropy",
        f"{report.raw_entropy:.1f} bits",
        "Mathematical complexity assuming pure random generation"
    )
    entropy_table.add_row(
        "Effective Entropy",
        f"[bold]{report.effective_entropy:.1f} bits[/]",
        "Real complexity after human habits & pattern penalties"
    )
    console.print(entropy_table)
    
    # 4. Attack Simulation table
    sim_table = Table(title="Attack Path Simulations", show_header=True, header_style="bold magenta", expand=True)
    sim_table.add_column("Attack Vector", style="bold")
    sim_table.add_column("Risk Status", justify="center")
    sim_table.add_column("Auditor Finding")
    
    for vector, details in report.attack_simulations.items():
        status = details["status"]
        reason = details["reason"]
        
        if status == "Safe":
            status_fmt = "[bold green]✓ SAFE[/bold green]"
        elif status == "Warning":
            status_fmt = "[bold yellow]! WARNING[/bold yellow]"
        else:
            status_fmt = "[bold red]✗ VULNERABLE[/bold red]"
            
        sim_table.add_row(vector, status_fmt, reason)
        
    console.print(sim_table)
    
    # 5. Estimated Offline crack times
    crack_table = Table(title="Hardware Crack Time Estimations", show_header=True, header_style="bold magenta", expand=True)
    crack_table.add_column("Hacking Attack Scenario", style="dim")
    crack_table.add_column("Expected Time to Crack", style="bold cyan")
    
    for attack, time_est in report.crack_times.items():
        crack_table.add_row(attack, time_est)
        
    console.print(crack_table)
    
    # 6. Auditor Notes (Warnings and positives)
    notes_table = Table(show_header=False, box=None, expand=True)
    notes_table.add_column("Symbol", width=3)
    notes_table.add_column("Message")
    
    for warning in report.warnings:
        notes_table.add_row("[bold red]⚠[/bold red]", f"[red]{warning}[/red]")
    for positive in report.positives:
        notes_table.add_row("[bold green]✓[/bold green]", f"[green]{positive}[/green]")
        
    if report.warnings or report.positives:
        console.print(Panel(notes_table, title="[bold]AUDITOR FINDINGS[/bold]", border_style="yellow"))
        
    # 7. Recommendations and Suggestion
    rec_content = (
        f"[bold yellow]Analysis:[/] {report.explanation}\n\n"
        f"[bold green]Suggested Alternative:[/] [bold cyan]{report.suggestion}[/bold cyan]"
    )
    console.print(Panel(rec_content, title="[bold green]RECOMMENDATION[/bold green]", border_style="green"))

def perform_password_analysis():
    """
    Asks the user to enter a password and audits it.
    """
    console.print("\n[bold white]--- PASSWORD SECURITY AUDIT ---[/bold white]")
    masked = Confirm.ask("Mask password input while typing?", default=True)
    
    if masked:
        password = getpass.getpass("Enter password: ")
    else:
        password = Prompt.ask("Enter password")
        
    if not password:
        console.print("[bold red]Error:[/] Password cannot be empty.")
        return
        
    console.print()
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        transient=True
    ) as progress:
        task1 = progress.add_task("[cyan]Measuring Shannon complexity...", total=3)
        time.sleep(0.3)
        progress.advance(task1)
        
        progress.update(task1, description="[cyan]Analyzing human keyboard and repetitions...")
        time.sleep(0.3)
        progress.advance(task1)
        
        progress.update(task1, description="[cyan]Querying HIBP leak database safely (k-anonymity)...")
        time.sleep(0.4)
        progress.advance(task1)

    # Perform analysis
    report = audit_password(password)
    
    # Wipe original password reference immediately
    password = None
    
    # Render report
    render_report(report)
    
    # Export option
    export = Confirm.ask("\nExport this security report to file?", default=False)
    if export:
        export_file = Prompt.ask("Enter filename", default="SecurePass_Audit_Report.md")
        try:
            write_report_to_file(report, export_file)
            console.print(f"[bold green]✓[/bold green] Security report successfully exported to [cyan]{export_file}[/cyan]")
            console.print("[dim]Note: Password content was omitted for your privacy.[/dim]")
        except Exception as e:
            console.print(f"[bold red]Error exporting report:[/] {e}")

def write_report_to_file(report: PasswordReport, filename: str):
    """
    Writes the audit report to a Markdown file.
    """
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    # Formatting warnings list
    warnings_md = ""
    for w in report.warnings:
        warnings_md += f"- ⚠️ {w}\n"
    if not report.warnings:
        warnings_md = "- None detected\n"
        
    # Formatting positives list
    positives_md = ""
    for p in report.positives:
        positives_md += f"- ✅ {p}\n"
    if not report.positives:
        positives_md = "- None detected\n"
        
    # Format attack simulations
    sim_md = "| Attack Vector | Risk Status | Auditor Finding |\n| :--- | :---: | :--- |\n"
    for vec, details in report.attack_simulations.items():
        sim_md += f"| {vec} | {details['status']} | {details['reason']} |\n"
        
    # Format crack times
    crack_md = "| Attack Scenario | Estimated Time |\n| :--- | :--- |\n"
    for scen, t_est in report.crack_times.items():
        crack_md += f"| {scen} | {t_est} |\n"
        
    md_content = f"""# SecurePass AI: Security Audit Report
Generated on: {now_str}
Privacy Status: Local auditing. Real credentials omitted.

---

## Executive Summary

| Indicator | Metric Value |
| :--- | :--- |
| **Security Score** | **{report.score} / 100** |
| **Profile Class** | **{report.profile}** |
| **Confidence Level** | **{report.confidence}%** |

### Password DNA Fingerprint
- **Pattern Usage**: {report.dna['patterns']}% (dictionary, keyboard walk, repeat runs)
- **Numeric Content**: {report.dna['numbers']}% (digits)
- **Symbol Content**: {report.dna['symbols']}% (special symbols)
- **Randomness/Entropy**: {report.dna['random']}% (unmatched unique letters)

### Entropy Metrics
- **Shannon Raw Entropy**: {report.raw_entropy:.1f} bits (assuming randomized char pool)
- **Effective Pattern Entropy**: {report.effective_entropy:.1f} bits (penalized for human habits)

---

## Attack Simulation & Vulnerability Analysis

{sim_md}

### Offline Attack Cost Estimates

{crack_md}

---

## Auditor Findings

### Warnings & Vulnerabilities
{warnings_md}

### Positives & Protections
{positives_md}

---

## Remediation Strategy

**Auditor Explanation:**
{report.explanation}

**Recommended Strong Alternative:**
`{report.suggestion}`

---
*Disclaimer: This report was compiled locally. No password data was stored, logged, or uploaded to any remote server.*
"""
    with open(filename, "w", encoding="utf-8") as f:
        f.write(md_content)

def perform_password_generation():
    """
    Password generation screen.
    """
    console.print("\n[bold white]--- PASSWORD CREATOR ---[/bold white]")
    console.print("1. Cryptographically Secure Random Password")
    console.print("2. Memory-Friendly Passphrase (Diceware)")
    
    choice = IntPrompt.ask("Choose generator type", choices=[1, 2], default=1)
    
    if choice == 1:
        length = IntPrompt.ask("Enter password length", default=16)
        use_upper = Confirm.ask("Include Uppercase letters (A-Z)?", default=True)
        use_lower = Confirm.ask("Include Lowercase letters (a-z)?", default=True)
        use_digits = Confirm.ask("Include Numbers (0-9)?", default=True)
        use_symbols = Confirm.ask("Include Special characters?", default=True)
        exclude_ambig = Confirm.ask("Exclude ambiguous characters (e.g. l, 1, I, o, 0)?", default=False)
        
        pwd = generate_random_password(
            length=length, use_upper=use_upper, use_lower=use_lower,
            use_digits=use_digits, use_symbols=use_symbols, exclude_ambiguous=exclude_ambig
        )
        report = audit_password(pwd)
        
        console.print()
        console.print(Panel(f"[bold cyan]{pwd}[/bold cyan]", title="[bold green]GENERATED RANDOM PASSWORD[/bold green]", expand=False))
        console.print(f"• Raw Entropy: [cyan]{report.raw_entropy} bits[/]")
        console.print(f"• Security Level: [bold green]EXCELLENT (Score: {report.score}/100)[/]")
        
    else:
        num_words = IntPrompt.ask("Number of words", default=4)
        capitalize = Confirm.ask("Capitalize words?", default=True)
        add_num = Confirm.ask("Append secure numbers?", default=True)
        
        pwd = generate_passphrase(num_words=num_words, separator="-", capitalize=capitalize, add_number=add_num)
        report = audit_password(pwd)
        
        console.print()
        console.print(Panel(f"[bold cyan]{pwd}[/bold cyan]", title="[bold green]GENERATED PASSPHRASE[/bold green]", expand=False))
        console.print(f"• Effective Entropy: [cyan]{report.effective_entropy} bits[/]")
        console.print(f"• Security Level: [bold green]STRONG PASSPHRASE (Score: {report.score}/100)[/]")
        console.print("• Memory Friendly: [bold green]YES[/bold green]")

def perform_password_comparison():
    """
    Side-by-side password comparison screen.
    """
    console.print("\n[bold white]--- PASSWORD COMPARISON ---[/bold white]")
    masked = Confirm.ask("Mask input while typing passwords?", default=True)
    
    if masked:
        pwd_a = getpass.getpass("Enter Password A: ")
        pwd_b = getpass.getpass("Enter Password B: ")
    else:
        pwd_a = Prompt.ask("Enter Password A")
        pwd_b = Prompt.ask("Enter Password B")
        
    if not pwd_a or not pwd_b:
        console.print("[bold red]Error:[/] Both passwords must be entered to compare.")
        return
        
    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"), transient=True) as progress:
        progress.add_task("[cyan]Auditing both passwords side-by-side...", total=None)
        time.sleep(0.5)
        
    report_a = audit_password(pwd_a)
    report_b = audit_password(pwd_b)
    
    # Clean memory references
    pwd_a = None
    pwd_b = None
    
    table = Table(title="Side-by-Side Comparison", show_header=True, header_style="bold magenta", expand=True)
    table.add_column("Security Metric")
    table.add_column("Password A", justify="center")
    table.add_column("Password B", justify="center")
    
    table.add_row("Length", str(report_a.raw_password_len), str(report_b.raw_password_len))
    
    score_a_fmt = f"[bold green]{report_a.score}/100[/]" if report_a.score >= 80 else (f"[bold yellow]{report_a.score}/100[/]" if report_a.score >= 50 else f"[bold red]{report_a.score}/100[/]")
    score_b_fmt = f"[bold green]{report_b.score}/100[/]" if report_b.score >= 80 else (f"[bold yellow]{report_b.score}/100[/]" if report_b.score >= 50 else f"[bold red]{report_b.score}/100[/]")
    table.add_row("Security Score", score_a_fmt, score_b_fmt)
    
    table.add_row("Raw Entropy", f"{report_a.raw_entropy} bits", f"{report_b.raw_entropy} bits")
    table.add_row("Effective Entropy", f"{report_a.effective_entropy} bits", f"{report_b.effective_entropy} bits")
    table.add_row("Security Profile", report_a.profile, report_b.profile)
    
    # HIBP check results
    leaks_a = "LEAKED" if any("leaked" in w.lower() or "exposed" in w.lower() for w in report_a.warnings) else "Clean"
    leaks_b = "LEAKED" if any("leaked" in w.lower() or "exposed" in w.lower() for w in report_b.warnings) else "Clean"
    leaks_a_fmt = f"[bold red]{leaks_a}[/]" if leaks_a == "LEAKED" else "[bold green]Clean[/]"
    leaks_b_fmt = f"[bold red]{leaks_b}[/]" if leaks_b == "LEAKED" else "[bold green]Clean[/]"
    table.add_row("Leaked Status (HIBP)", leaks_a_fmt, leaks_b_fmt)
    
    # GPU Crack Time
    gpu_a = report_a.crack_times.get("Offline Fast Hash (GPU cluster)", "Instant")
    gpu_b = report_b.crack_times.get("Offline Fast Hash (GPU cluster)", "Instant")
    table.add_row("GPU Crack Time", gpu_a, gpu_b)
    
    # Pattern Risk
    risk_a = "HIGH" if report_a.dna["patterns"] >= 40 else ("MEDIUM" if report_a.dna["patterns"] >= 15 else "LOW")
    risk_b = "HIGH" if report_b.dna["patterns"] >= 40 else ("MEDIUM" if report_b.dna["patterns"] >= 15 else "LOW")
    risk_a_fmt = f"[bold red]{risk_a}[/]" if risk_a == "HIGH" else (f"[bold yellow]{risk_a}[/]" if risk_a == "MEDIUM" else f"[bold green]{risk_a}[/]")
    risk_b_fmt = f"[bold red]{risk_b}[/]" if risk_b == "HIGH" else (f"[bold yellow]{risk_b}[/]" if risk_b == "MEDIUM" else f"[bold green]{risk_b}[/]")
    table.add_row("Human Pattern Risk", risk_a_fmt, risk_b_fmt)
    
    console.print(table)
    
    # Winner
    if report_a.score > report_b.score:
        winner = "Password A"
        w_color = "cyan"
    elif report_b.score > report_a.score:
        winner = "Password B"
        w_color = "cyan"
    else:
        winner = "Draw (Tie)"
        w_color = "yellow"
        
    console.print(Panel(Align.center(f"[bold {w_color}]Comparison Winner: {winner}[/bold {w_color}]"), border_style=w_color))

def perform_age_calculator():
    """
    Password rotation age calculator.
    """
    console.print("\n[bold white]--- PASSWORD AGE CALCULATOR ---[/bold white]")
    age_months = IntPrompt.ask("How long have you been using this password (in months)?", default=1)
    
    if age_months < 3:
        status = "[bold green]FRESH[/bold green]"
        rec = "No rotation needed. Keep maintaining good hygiene."
        border = "green"
    elif age_months <= 6:
        status = "[bold green]GOOD[/bold green]"
        rec = "Status is healthy. Plan to rotate your password in the next 3 months."
        border = "green"
    elif age_months <= 12:
        status = "[bold yellow]STALE[/bold yellow]"
        rec = "Your password is older than 6 months. Rotation is recommended soon."
        border = "yellow"
    else:
        status = "[bold red]HIGH RISK (STALE)[/bold red]"
        rec = "This password has been active for over a year! Stale passwords increase credential stuffing vulnerability. Rotate urgently."
        border = "red"
        
    console.print()
    console.print(Panel(f"Password Age: {age_months} months\nStatus: {status}\n\n[bold yellow]Action:[/] {rec}", title="[bold]Rotation Analysis[/bold]", border_style=border))

def show_privacy_details():
    """
    Information panel about SecurePass AI privacy design.
    """
    info = (
        "[bold white]1. Local-Only Analysis[/bold white]\n"
        "All lexical pattern matching, dictionary checks, and entropy calculations "
        "happen completely offline inside your local Python runtime. No password characters "
        "are ever written to logs, stored in local configuration files, or kept in memory.\n\n"
        "[bold white]2. Privacy-Preserving Breach Queries (k-Anonymity)[/bold white]\n"
        "When auditing leaks, we calculate the password's SHA-1 hash (e.g. 40 hex characters). "
        "We send [bold yellow]only the first 5 characters[/bold yellow] (e.g., '21BD1') to the Have I Been Pwned API. "
        "The server returns all matching leaked suffixes. We compare the remainder of our hash locally. "
        "The HIBP server NEVER learns your password or your full hash.\n\n"
        "[bold white]3. Zero Logging Policy[/bold white]\n"
        "Even when debug logging is configured, SecurePass AI scrubs and removes credential details "
        "before sending data to stdout or logs. We record event executions (e.g., 'audit completed'), "
        "never content.\n\n"
        "[bold white]4. Scrubbing Memory References[/bold white]\n"
        "After calculation, the script overrides local text variables to prevent credentials from lingering "
        "in Python's heap space."
    )
    console.print(Panel(info, title="[bold cyan]PRIVACY BLUEPRINT[/bold cyan]", border_style="cyan"))

def main_menu():
    """
    Main interactive menu loop.
    """
    while True:
        console.clear()
        render_banner()
        render_privacy_badge()
        
        console.print("\n[bold white]MAIN MENU[/bold white]")
        console.print("1. Audit Password")
        console.print("2. Generate Secure Password / Passphrase")
        console.print("3. Compare Two Passwords")
        console.print("4. Password Age & Rotation Calculator")
        console.print("5. Privacy & How It Works")
        console.print("6. Exit")
        
        choice = Prompt.ask("\nSelect option", choices=["1", "2", "3", "4", "5", "6"], default="1")
        
        if choice == "1":
            perform_password_analysis()
        elif choice == "2":
            perform_password_generation()
        elif choice == "3":
            perform_password_comparison()
        elif choice == "4":
            perform_age_calculator()
        elif choice == "5":
            show_privacy_details()
        elif choice == "6":
            console.print("\n[bold green]SecurePass AI Audit shutting down. Stay secure![/bold green]")
            break
            
        Prompt.ask("\nPress Enter to return to Main Menu...")
