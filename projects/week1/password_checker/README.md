# SecurePass AI: Privacy-Preserving Password Intelligence Auditor

SecurePass AI is a professional, local-first password security auditor. Unlike basic validators that only verify trivial rules (such as length or digit counts), SecurePass AI behaves like a real cybersecurity tool—scoring passwords, analyzing spatial keyboard patterns, estimating brute-force resistance, testing leak records safely via k-anonymity, and generating strong alternatives.

---

## Key Features

*   **🧬 Password DNA Fingerprinting**  
    Visualizes the structural makeup of your password. Categorizes characters into **Patterns** (dictionary words, keyboard walk paths, or repeating characters), **Numbers**, **Symbols**, and **Randomness**, presenting them in a colorized stacked bar chart in your terminal.
*   **🧮 Pattern-Adjusted Effective Entropy**  
    Computes both Shannon Raw Entropy (theoretical complexity) and **Effective Entropy** (heuristically penalized for common human habits, repeating strings, dictionary matches, or predictable layouts).
*   **🛡️ Visual Attack Path Simulations**  
    Simulates hacking attempts locally, checking if a password is vulnerable to dictionary lookups, hybrid modifications (like word + number suffixes), spatial patterns, or brute-force scenarios across varying hardware rigs (GPU arrays, supercomputers).
*   **🔒 Local-First, Zero-Persistence Privacy**  
    Your password never leaves the runtime. Leak checking utilizes the **Have I Been Pwned API** with **k-anonymity** protocol (sending only the first 5 characters of the SHA-1 hash). Debug logs are scrubbed, and memory references are cleared immediately after calculations.
*   **👥 Side-by-Side Comparisons**  
    Compare two passwords on key metrics like score, raw/effective entropy, profile types, crack times, and leak status to choose the superior credential.
*   **📅 Age & Rotation Calculator**  
    Evaluates password stale risk based on months active and flags rotating recommendations.
*   **📑 Audit Report Exporting**  
    Generates structured, professional Markdown reports (`SecurePass_Audit_Report.md`) summarizing vulnerabilities and remediation actions while **omitting the raw password** for absolute privacy.

---

## Directory Architecture

The project implements a clean core-UI separation layer, making the underlying security engine portable to future web, API, or GUI frameworks.

```
password_checker/
├── password_checker.py      # Entry point script
├── config.py                # Configuration and privacy flags
├── requirements.txt         # Package dependencies
│
├── core/                    # Core Security Engine (Zero UI dependencies)
│   ├── __init__.py
│   ├── models.py            # Dataclass models (PasswordReport)
│   ├── entropy.py           # Shannon & Effective entropy, formatters
│   ├── breach_check.py      # k-Anonymity breach lookup (requests)
│   ├── generator.py         # Passphrase & random secure creators
│   ├── analyzer.py          # Auditor, DNA, and template matcher
│   └── explain.py           # Plain-English technical translator
│
├── data/                    # Static dictionaries
│   ├── common_passwords.txt # Top common leaked passwords
│   └── words.txt            # Nouns/adjectives for passphrase generation
│
├── ui/                      # Presentation Layer
│   ├── __init__.py
│   └── terminal.py          # Rich terminal interfaces and loop logic
│
└── tests/                   # Automation Suite
    ├── __init__.py
    └── test_security.py     # Edge case validations (Unicode, long passwords)
```

---

## Getting Started

### Prerequisites
*   Python 3.10 or higher.
*   Internet connection (optional, needed only for Have I Been Pwned breach checks; offline mode handles this gracefully).

### 1. Installation
Navigate to the project directory and install the required dependencies:
```bash
cd password_checker
pip install -r requirements.txt
```

### 2. Run the Application
Execute the auditor loop directly from the console:
```bash
python3 password_checker.py
```

### 3. Run Automated Tests
Verify library logic, edge cases (Unicode strings, empty strings, trailing whitespaces, and 500-character-long inputs) by running the test suite:
```bash
python3 -m unittest tests/test_security.py
```

---

## How It Works: Privacy Design

### Secure Breach Lookup (k-Anonymity)
When checking if a password has been compromised, standard checkers send the password in plain text to a server. SecurePass AI enforces a zero-trust model:

```
[ Your Password ]
        │
        ▼ (Local Hash)
   [ SHA-1 Hash ] ─────► E.g., 21BD1526D3...
        │
        ├── (Take prefix - First 5 characters)
        │     21BD1  ──► Send to Have I Been Pwned API
        │
        └── (Take suffix - Remaining 35 characters)
              526D3... ──► Kept local
```

The API returns all suffixes in their breach records beginning with `21BD1`. SecurePass AI checks if your suffix exists in that returned subset locally on your machine. The external server **never receives your password or your full hash**.

### Memory Sanitation
Standard Python strings reside in the interpreter's heap memory. To minimize shoulder-surfing and heap dumps extraction risk:
- All raw password arguments are processed locally within the immediate analysis scope.
- Scoped string references are scrubbed and reassigned to `None` immediately following execution.
- Exported Markdown reports write metadata and score breakdowns but **never write raw credentials**.
