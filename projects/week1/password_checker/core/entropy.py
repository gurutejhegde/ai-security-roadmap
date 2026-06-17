import math
from typing import Dict, Tuple

def calculate_pool_size(password: str) -> int:
    """
    Calculates the character pool size based on the types of characters in the password.
    """
    if not password:
        return 0
        
    pool_size = 0
    has_lower = False
    has_upper = False
    has_digit = False
    has_symbol = False
    has_unicode = False

    # Check characters
    for char in password:
        val = ord(char)
        if 97 <= val <= 122:  # a-z
            has_lower = True
        elif 65 <= val <= 90:  # A-Z
            has_upper = True
        elif 48 <= val <= 57:  # 0-9
            has_digit = True
        elif 32 <= val <= 47 or 58 <= val <= 64 or 91 <= val <= 96 or 123 <= val <= 126:
            has_symbol = True
        else:
            # Any character outside standard ASCII printable
            has_unicode = True

    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digit:
        pool_size += 10
    if has_symbol:
        pool_size += 32
    if has_unicode:
        # Unicode characters expand the pool size significantly
        pool_size += 80

    return pool_size

def calculate_shannon_entropy(password: str) -> float:
    """
    Calculates standard Shannon entropy: Length * log2(Pool Size)
    """
    length = len(password)
    if length == 0:
        return 0.0
        
    pool_size = calculate_pool_size(password)
    if pool_size <= 1:
        return 0.0
        
    return length * math.log2(pool_size)

def format_time(seconds: float) -> str:
    """
    Converts seconds into a readable human format.
    """
    if seconds < 1.0:
        return "Instant (< 1 second)"
    
    # Time constants in seconds
    MINUTE = 60
    HOUR = 3600
    DAY = 86400
    YEAR = 31536000
    
    if seconds < MINUTE:
        return f"{int(seconds)} seconds"
    elif seconds < HOUR:
        mins = int(seconds / MINUTE)
        return f"{mins} minute" + ("s" if mins > 1 else "")
    elif seconds < DAY:
        hours = int(seconds / HOUR)
        return f"{hours} hour" + ("s" if hours > 1 else "")
    elif seconds < YEAR:
        days = int(seconds / DAY)
        return f"{days} day" + ("s" if days > 1 else "")
    else:
        years = seconds / YEAR
        if years < 100:
            return f"{int(years)} year" + ("s" if int(years) > 1 else "")
        elif years < 10000:
            return f"{int(years):,} years"
        elif years < 1_000_000:
            return f"{int(years/1000):,} thousand years"
        elif years < 1_000_000_000:
            return f"{years/1_000_000:.1f} million years"
        elif years < 13_700_000_000:
            return f"{years/1_000_000_000:.1f} billion years"
        else:
            return "Longer than the age of the universe"

def get_crack_time_estimates(entropy: float) -> Dict[str, str]:
    """
    Calculates estimated cracking times for different guessing speeds.
    Uses: Seconds = (2^(entropy - 1)) / guesses_per_second
    """
    if entropy <= 0:
        return {
            "Online Attack (Rate-limited)": "Instant",
            "Offline Slow Hash (Bcrypt)": "Instant",
            "Offline Fast Hash (GPU cluster)": "Instant",
            "Nation-State/Supercomputer": "Instant"
        }
    if entropy > 1000:
        return {
            "Online Attack (Rate-limited)": "Longer than the age of the universe",
            "Offline Slow Hash (Bcrypt)": "Longer than the age of the universe",
            "Offline Fast Hash (GPU cluster)": "Longer than the age of the universe",
            "Nation-State/Supercomputer": "Longer than the age of the universe"
        }
        
    guesses = 2 ** (entropy - 1)
    
    # Guessing speeds (guesses per second)
    speeds = {
        "Online Attack (Rate-limited)": 100,             # 100 H/s
        "Offline Slow Hash (Bcrypt)": 10_000,            # 10 kH/s
        "Offline Fast Hash (GPU cluster)": 10_000_000_000,# 10 GH/s
        "Nation-State/Supercomputer": 10_000_000_000_000 # 10 TH/s
    }
    
    estimates = {}
    for attack_name, speed in speeds.items():
        seconds = guesses / speed
        estimates[attack_name] = format_time(seconds)
        
    return estimates
