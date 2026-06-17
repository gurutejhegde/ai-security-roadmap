import re
import os
import config
from core.models import PasswordReport
from core.entropy import calculate_shannon_entropy, get_crack_time_estimates
from core.breach_check import check_password_breach
from core.generator import generate_passphrase, generate_random_password
from core.explain import generate_explanation

# Caches for local data files to avoid reloading on every query
_common_passwords = None
_dictionary_words = None

def load_common_passwords() -> set[str]:
    """
    Loads common passwords set from data/common_passwords.txt.
    """
    global _common_passwords
    if _common_passwords is not None:
        return _common_passwords
    passwords = set()
    if os.path.exists(config.COMMON_PASSWORDS_PATH):
        try:
            with open(config.COMMON_PASSWORDS_PATH, "r", encoding="utf-8") as f:
                for line in f:
                    p = line.rstrip("\r\n").lower()
                    if p:
                        passwords.add(p)
        except Exception:
            pass
    _common_passwords = passwords
    return passwords

def load_dictionary_words() -> set[str]:
    """
    Loads dictionary words set from data/words.txt.
    """
    global _dictionary_words
    if _dictionary_words is not None:
        return _dictionary_words
    words = set()
    if os.path.exists(config.WORDS_PATH):
        try:
            with open(config.WORDS_PATH, "r", encoding="utf-8") as f:
                for line in f:
                    w = line.strip().lower()
                    if w:
                        words.add(w)
        except Exception:
            pass
    _dictionary_words = words
    return words

# Keyboard sequence sets for walk detection
KEYBOARD_ROWS = [
    "qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890",
    "poiuytrewq", "lkjhgfdsa", "mnbvcxz", "0987654321"
]
KEYBOARD_DIAGONALS = [
    "qaz", "wsx", "edc", "rfv", "tgb", "yhn", "ujm", "ik,", "ol.",
    "zaq", "xsw", "cde", "vfr", "bgt", "nhy", "mju", ",ki", ".lo"
]

def detect_keyboard_patterns(password: str) -> list[tuple[int, int, str]]:
    """
    Scans for spatial keyboard sequences of length >= 3.
    Returns list of (start_idx, end_idx, matched_string).
    """
    matches = []
    pwd_lower = password.lower()
    n = len(pwd_lower)
    matched = [False] * n
    
    # Check sequences from longest (8) down to shortest (3)
    for w_len in range(min(8, n), 2, -1):
        for i in range(n - w_len + 1):
            if any(matched[i + k] for k in range(w_len)):
                continue
            sub = pwd_lower[i : i + w_len]
            is_match = False
            for row in KEYBOARD_ROWS:
                if sub in row:
                    is_match = True
                    break
            if not is_match:
                for diag in KEYBOARD_DIAGONALS:
                    if sub in diag:
                        is_match = True
                        break
            if is_match:
                matches.append((i, i + w_len - 1, password[i : i + w_len]))
                for k in range(w_len):
                    matched[i + k] = True
                    
    return matches

def detect_sequences(password: str) -> list[tuple[int, int, str]]:
    """
    Scans for sequential runs (alphabetical or numeric) of length >= 3.
    Returns list of (start_idx, end_idx, matched_string).
    """
    matches = []
    n = len(password)
    if n < 3:
        return matches
        
    pwd_lower = password.lower()
    i = 0
    while i < n - 2:
        # Check ascending sequence (e.g. abc, 123)
        run_len = 1
        while i + run_len < n:
            diff = ord(pwd_lower[i + run_len]) - ord(pwd_lower[i + run_len - 1])
            if diff == 1:
                run_len += 1
            else:
                break
        if run_len >= 3:
            matches.append((i, i + run_len - 1, password[i : i + run_len]))
            i += run_len
            continue
            
        # Check descending sequence (e.g. cba, 321)
        run_len = 1
        while i + run_len < n:
            diff = ord(pwd_lower[i + run_len]) - ord(pwd_lower[i + run_len - 1])
            if diff == -1:
                run_len += 1
            else:
                break
        if run_len >= 3:
            matches.append((i, i + run_len - 1, password[i : i + run_len]))
            i += run_len
            continue
            
        i += 1
        
    return matches

def detect_repetitions(password: str) -> list[tuple[int, int, str]]:
    """
    Scans for character repetitions (e.g. aaa, !!!) of length >= 3.
    """
    matches = []
    n = len(password)
    if n < 3:
        return matches
        
    pwd_lower = password.lower()
    i = 0
    while i < n - 2:
        run_len = 1
        while i + run_len < n and pwd_lower[i + run_len] == pwd_lower[i]:
            run_len += 1
        if run_len >= 3:
            matches.append((i, i + run_len - 1, password[i : i + run_len]))
            i += run_len
        else:
            i += 1
            
    return matches

def detect_dictionary_matches(password: str) -> list[tuple[int, int, str]]:
    """
    Scans for embedded dictionary words of length >= 4.
    """
    matches = []
    pwd_lower = password.lower()
    n = len(pwd_lower)
    if n < 4:
        return matches
        
    common_set = load_common_passwords()
    word_set = load_dictionary_words()
    combined = common_set.union(word_set)
    
    matched = [False] * n
    # Limit max check size to 25 to prevent performance drops on huge strings
    max_w_len = min(25, n)
    
    for w_len in range(max_w_len, 3, -1):
        for i in range(n - w_len + 1):
            if any(matched[i + k] for k in range(w_len)):
                continue
            sub = pwd_lower[i : i + w_len]
            if sub in combined:
                matches.append((i, i + w_len - 1, password[i : i + w_len]))
                for k in range(w_len):
                    matched[i + k] = True
                    
    return matches

def detect_template(password: str) -> tuple[bool, str]:
    """
    Detects common structural layout templates in the password.
    For performance safety with huge inputs, only runs on strings shorter than 50.
    """
    if not password or len(password) >= 50:
        return False, ""
        
    # Word + Symbol + Numbers (e.g. Gurutej@123)
    if re.match(r"^[A-Za-z]+[^A-Za-z0-9]+[0-9]+$", password):
        return True, "Word + Symbol + Numbers"
        
    # Word + Numbers (e.g. football123)
    if re.match(r"^[A-Za-z]+[0-9]+$", password):
        return True, "Word + Numbers"
        
    # Numbers + Word + Symbol (e.g. 123hello!)
    if re.match(r"^[0-9]+[A-Za-z]+[^A-Za-z0-9]+$", password):
        return True, "Numbers + Word + Symbol"
        
    # Numbers + Word (e.g. 123hello)
    if re.match(r"^[0-9]+[A-Za-z]+$", password):
        return True, "Numbers + Word"
        
    return False, ""

def audit_password(password: str) -> PasswordReport:
    """
    Performs a comprehensive security analysis on a given password.
    Ensures safe handling: strips newlines, and wipes/references local variables safely.
    """
    # Sanitize: strip trailing newlines (e.g. copy/paste errors), but preserve trailing spaces
    sanitized = password.rstrip("\r\n")
    length = len(sanitized)
    
    if length == 0:
        report = PasswordReport(
            raw_password_len=0,
            score=0,
            confidence=100,
            raw_entropy=0.0,
            effective_entropy=0.0,
            profile="Weak Classic",
            warnings=["Password is empty"],
            positives=[],
            dna={"patterns": 0.0, "numbers": 0.0, "symbols": 0.0, "random": 0.0},
            crack_times=get_crack_time_estimates(0.0),
            attack_simulations={
                "Dictionary Attack": {"status": "Vulnerable", "reason": "Empty input"},
                "Hybrid Attack": {"status": "Vulnerable", "reason": "Empty input"},
                "Pattern Attack": {"status": "Vulnerable", "reason": "Empty input"},
                "Brute Force": {"status": "Vulnerable", "reason": "Empty input"}
            },
            suggestion=generate_passphrase(4),
            explanation="The password is empty. Please enter a valid password."
        )
        return report

    # 1. Run local audits
    kb_matches = detect_keyboard_patterns(sanitized)
    seq_matches = detect_sequences(sanitized)
    rep_matches = detect_repetitions(sanitized)
    dict_matches = detect_dictionary_matches(sanitized)
    has_template, template_type = detect_template(sanitized)
    
    # 2. Check leaks (Have I Been Pwned API)
    is_breached, breach_count, breach_status = check_password_breach(sanitized)
    
    # 3. Calculate Shannon Entropy
    raw_entropy = calculate_shannon_entropy(sanitized)
    
    # 4. Calculate Effective Entropy
    # Apply penalties to Shannon entropy for human structures
    entropy_deductions = 0.0
    for _ in dict_matches:
        entropy_deductions += 20.0
    for _ in kb_matches:
        entropy_deductions += 12.0
    for _ in seq_matches:
        entropy_deductions += 10.0
    for _ in rep_matches:
        entropy_deductions += 10.0
    if has_template:
        entropy_deductions += 15.0
        
    common_passwords = load_common_passwords()
    is_common = sanitized.lower() in common_passwords
    if is_common:
        entropy_deductions += 40.0
        
    effective_entropy = max(0.0, raw_entropy - entropy_deductions)
    # Effective entropy cannot exceed raw entropy
    effective_entropy = min(effective_entropy, raw_entropy)
    
    # 5. Calculate Password DNA
    dna = calculate_dna(sanitized, kb_matches, seq_matches, rep_matches, dict_matches)
    
    # 6. scoring system
    # Base score on length
    if length < 8:
        base_score = 10
    elif length < 12:
        base_score = 25
    elif length < 16:
        base_score = 45
    else:
        base_score = 60
        
    # Base score on character class diversity
    has_lower = any(c.islower() for c in sanitized)
    has_upper = any(c.isupper() for c in sanitized)
    has_digit = any(c.isdigit() for c in sanitized)
    has_symbol = any(c in "!@#$%^&*()_+-=[]{}|;:,.<>/?`~'\"\\" for c in sanitized)
    has_unicode = any(ord(c) > 127 for c in sanitized)
    
    div_count = sum([has_lower, has_upper, has_digit, has_symbol])
    diversity_points = div_count * 8
    if div_count == 4:
        diversity_points += 8  # Full house bonus
    if has_unicode:
        diversity_points += 10  # Unicode bonus
        
    score = base_score + diversity_points
    
    # Deductions
    deductions = 0
    if is_common:
        deductions += 60
    if kb_matches:
        deductions += min(30, 15 * len(kb_matches))
    if seq_matches:
        deductions += min(20, 10 * len(seq_matches))
    if rep_matches:
        deductions += min(20, 10 * len(rep_matches))
    if dict_matches:
        deductions += min(40, 20 * len(dict_matches))
    if has_template:
        deductions += 15
        
    # Entropy penalty
    if effective_entropy < 30:
        deductions += 30
    elif effective_entropy < 50:
        deductions += 15
    elif effective_entropy >= 80:
        deductions -= 10  # Bonus
        
    score = max(0, min(100, score - deductions))
    
    # Strict score clamps for weak edge cases
    if length < 8:
        score = min(25, score)
    if is_common or breach_count > 100:
        score = min(15, score)
    elif is_breached:
        score = min(25, score)
        
    # 7. Warnings and Positives compile
    warnings = []
    positives = []
    
    if length < 8:
        warnings.append("Critical: Password is too short (less than 8 characters)")
    elif length < 12:
        warnings.append("Warning: Password is relatively short (less than 12 characters)")
    else:
        if length >= 16:
            positives.append(f"Excellent length ({length} characters)")
        else:
            positives.append(f"Good length ({length} characters)")
            
    if is_common:
        warnings.append("Critical: Highly common password found in local dictionary database")
        
    for _, _, s in kb_matches:
        warnings.append(f"Keyboard pattern detected: '{s}'")
    for _, _, s in seq_matches:
        warnings.append(f"Sequential run detected: '{s}'")
    for _, _, s in rep_matches:
        warnings.append(f"Repetitive run detected: '{s}'")
    for _, _, s in dict_matches:
        warnings.append(f"Common dictionary word detected: '{s}'")
        
    if has_template:
        warnings.append(f"Predictable structure detected: {template_type}")
        
    if is_breached:
        warnings.append(f"Leaked password: Found in {breach_count:,} data breaches")
    elif breach_status == "clean":
        positives.append("Clean: Not found in Have I Been Pwned breach records")
        
    if div_count == 4:
        positives.append("Good variety: Uses lowercase, uppercase, numbers, and symbols")
    if has_unicode:
        positives.append("High diversity: Uses non-ASCII/Unicode characters")
        
    if effective_entropy >= 65:
        positives.append("Strong resistance to brute force attacks")
        
    # 8. Personality Profile Classify
    if score >= 85 and dna["random"] >= 50:
        profile = "Randomly Generated"
    elif dna["patterns"] >= 40 and dna["numbers"] >= 10 and dna["symbols"] >= 5:
        profile = "Human Pattern-Based"
    elif dna["patterns"] >= 30 and len(kb_matches) > 0:
        profile = "Keyboard Walk"
    elif dna["patterns"] >= 30 and (len(seq_matches) > 0 or len(rep_matches) > 0):
        profile = "Repetitive/Sequential"
    elif score < 40:
        profile = "Weak Classic"
    else:
        profile = "Standard Hybrid"
        
    # 9. Confidence Level
    confidence = 100
    if breach_status in ("offline", "error"):
        confidence = 75  # HIBP check skipped, decrease confidence
        
    # 10. Crack times
    crack_times = get_crack_time_estimates(effective_entropy)
    
    # 11. Attack simulations
    dict_status = "Vulnerable" if (is_common or len(dict_matches) > 0) else "Safe"
    dict_reason = "Found in common leaks list" if is_common else ("Contains dictionary word" if dict_matches else "No dictionary matches")
    
    hybrid_status = "Vulnerable" if (has_template or (dict_matches and has_digit)) else "Safe"
    hybrid_reason = f"Matches layout: {template_type}" if has_template else ("Word with digit suffix" if (dict_matches and has_digit) else "No predictable additions")
    
    pattern_status = "Warning" if (kb_matches or seq_matches or rep_matches) else "Safe"
    pattern_reason = "Keyboard walks detected" if kb_matches else ("Sequences/repeats detected" if (seq_matches or rep_matches) else "No spatial/repetition patterns")
    
    gpu_time = crack_times.get("Offline Fast Hash (GPU cluster)", "Instant")
    if "Instant" in gpu_time or "seconds" in gpu_time or "minute" in gpu_time or "hour" in gpu_time or "day" in gpu_time:
        brute_status = "Vulnerable"
        brute_reason = f"Can be cracked offline in {gpu_time}"
    elif "year" in gpu_time and not ("million" in gpu_time or "billion" in gpu_time):
        brute_status = "Warning"
        brute_reason = f"Estimated offline crack time: {gpu_time}"
    else:
        brute_status = "Safe"
        brute_reason = f"Takes {gpu_time} to brute force offline"
        
    attack_simulations = {
        "Dictionary Attack": {"status": dict_status, "reason": dict_reason},
        "Hybrid Attack": {"status": hybrid_status, "reason": hybrid_reason},
        "Pattern Attack": {"status": pattern_status, "reason": pattern_reason},
        "Brute Force": {"status": brute_status, "reason": brute_reason}
    }
    
    # 12. Suggestion
    if score >= 80:
        suggestion = "Your password is strong. No replacement needed."
    else:
        # Generate custom suggestion
        if "dictionary" in str(warnings).lower() or "structure" in str(warnings).lower():
            # Dictionary/pattern based: suggest Diceware passphrase
            suggestion = generate_passphrase(4)
        else:
            # Short or random-like weak: suggest secure random password
            suggestion = generate_random_password(16)
            
    # 13. Explanation
    explanation = generate_explanation(warnings, profile, score)
    
    report = PasswordReport(
        raw_password_len=length,
        score=score,
        confidence=confidence,
        raw_entropy=round(raw_entropy, 1),
        effective_entropy=round(effective_entropy, 1),
        profile=profile,
        warnings=warnings,
        positives=positives,
        dna=dna,
        crack_times=crack_times,
        attack_simulations=attack_simulations,
        suggestion=suggestion,
        explanation=explanation
    )
    
    # Clean memory references
    sanitized = None
    pwd_lower = None
    
    return report

def calculate_dna(
    password: str,
    kb_matches,
    seq_matches,
    rep_matches,
    dict_matches
) -> dict[str, float]:
    """
    Computes structural DNA percentages for the password.
    """
    n = len(password)
    if n == 0:
        return {"patterns": 0.0, "numbers": 0.0, "symbols": 0.0, "random": 0.0}
        
    # Track indices matching patterns
    pattern_mask = [False] * n
    for start, end, _ in kb_matches + seq_matches + rep_matches + dict_matches:
        for idx in range(start, end + 1):
            if idx < n:
                pattern_mask[idx] = True
                
    pattern_cnt = 0
    digit_cnt = 0
    symbol_cnt = 0
    random_cnt = 0
    
    for i, c in enumerate(password):
        if pattern_mask[i]:
            pattern_cnt += 1
        elif c.isdigit():
            digit_cnt += 1
        elif c in "!@#$%^&*()_+-=[]{}|;:,.<>/?`~'\"\\":
            symbol_cnt += 1
        else:
            random_cnt += 1
            
    return {
        "patterns": round((pattern_cnt / n) * 100.0, 1),
        "numbers": round((digit_cnt / n) * 100.0, 1),
        "symbols": round((symbol_cnt / n) * 100.0, 1),
        "random": round((random_cnt / n) * 100.0, 1)
    }
