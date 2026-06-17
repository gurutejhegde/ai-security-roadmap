import hashlib
import requests
import config

def check_password_breach(password: str) -> tuple[bool, int, str]:
    """
    Checks if a password has been leaked in a data breach using Have I Been Pwned API.
    Uses k-anonymity (sends only first 5 characters of SHA-1 hash).
    
    Returns:
        (is_breached, count, status)
        where status is one of: 'clean', 'breached', 'offline', 'error'
    """
    if config.OFFLINE_MODE:
        return False, 0, "offline"
        
    if not password:
        return False, 0, "clean"
        
    try:
        # Calculate SHA-1 hash locally
        sha1_hash = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
        prefix = sha1_hash[:5]
        suffix = sha1_hash[5:]
        
        # Query Have I Been Pwned API using only the prefix
        url = f"{config.HIBP_API_URL}{prefix}"
        response = requests.get(
            url, 
            timeout=config.HIBP_TIMEOUT_SECONDS,
            headers={"User-Agent": "SecurePass-AI-Auditor"}
        )
        
        if response.status_code != 200:
            return False, 0, "error"
            
        # Parse the suffix lists
        for line in response.text.splitlines():
            parts = line.split(':')
            if len(parts) == 2:
                response_suffix, count_str = parts
                if response_suffix == suffix:
                    return True, int(count_str), "breached"
                    
        return False, 0, "clean"
        
    except (requests.RequestException, Exception):
        # Gracefully handle offline or failed connections
        return False, 0, "error"
