import secrets
import string
import os
import config

# Fallback word list in case data/words.txt is missing or empty
DEFAULT_WORDS = [
    "stone", "river", "forest", "mountain", "cloud", "ocean", "breeze", "shadow",
    "winter", "summer", "autumn", "spring", "valley", "canyon", "desert", "meadow",
    "garden", "castle", "bridge", "tower", "harbor", "pathway", "journey", "safari"
]

def load_wordlist() -> list[str]:
    """
    Loads the word list from the configured file path or returns a fallback list.
    """
    words = []
    if os.path.exists(config.WORDS_PATH):
        try:
            with open(config.WORDS_PATH, "r", encoding="utf-8") as f:
                words = [line.strip().lower() for line in f if line.strip()]
        except Exception:
            pass
            
    # Return words if loaded, else fallback
    return words if words else DEFAULT_WORDS

def generate_random_password(
    length: int = 16,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    exclude_ambiguous: bool = False
) -> str:
    """
    Generates a cryptographically secure random password.
    Ensures at least one character from each selected set is included.
    """
    if not (use_upper or use_lower or use_digits or use_symbols):
        # Default fallback if nothing selected
        use_lower = True
        use_digits = True

    # Character categories
    lower_chars = string.ascii_lowercase
    upper_chars = string.ascii_uppercase
    digit_chars = string.digits
    symbol_chars = "!@#$%^&*()_+-=[]{}|;:,.<>?"
    
    # Ambiguous characters: l, 1, I, o, 0, O, i, |, L
    if exclude_ambiguous:
        ambiguous = "l1Io0Oi|L"
        lower_chars = "".join(c for c in lower_chars if c not in ambiguous)
        upper_chars = "".join(c for c in upper_chars if c not in ambiguous)
        digit_chars = "".join(c for c in digit_chars if c not in ambiguous)
        symbol_chars = "".join(c for c in symbol_chars if c not in ambiguous)

    pools = []
    guaranteed = []
    
    if use_lower and lower_chars:
        pools.append(lower_chars)
        guaranteed.append(secrets.choice(lower_chars))
    if use_upper and upper_chars:
        pools.append(upper_chars)
        guaranteed.append(secrets.choice(upper_chars))
    if use_digits and digit_chars:
        pools.append(digit_chars)
        guaranteed.append(secrets.choice(digit_chars))
    if use_symbols and symbol_chars:
        pools.append(symbol_chars)
        guaranteed.append(secrets.choice(symbol_chars))

    if not pools:
        # Emergency fallback
        return "".join(secrets.choice(string.ascii_lowercase) for _ in range(length))

    combined_pool = "".join(pools)
    
    # Fill remaining characters
    remaining_length = max(0, length - len(guaranteed))
    for _ in range(remaining_length):
        guaranteed.append(secrets.choice(combined_pool))

    # Shuffle cryptographically securely to avoid starting with guaranteed letters
    # Python doesn't have secrets.shuffle, so we sort using random values
    shuffled = sorted(guaranteed, key=lambda x: secrets.randbelow(1000000))
    
    return "".join(shuffled)

def generate_passphrase(
    num_words: int = 4,
    separator: str = "-",
    capitalize: bool = True,
    add_number: bool = True
) -> str:
    """
    Generates a memorable Diceware-style passphrase using local dictionary words.
    E.g. forest-lunar-coffee-tiger-82
    """
    wordlist = load_wordlist()
    
    # Select random words
    chosen_words = [secrets.choice(wordlist) for _ in range(num_words)]
    
    # Apply casing
    if capitalize:
        chosen_words = [word.capitalize() for word in chosen_words]
        
    passphrase = separator.join(chosen_words)
    
    if add_number:
        # Generate secure 2 digit number
        num = secrets.randbelow(90) + 10  # 10 to 99
        passphrase = f"{passphrase}{separator}{num}"
        
    return passphrase
