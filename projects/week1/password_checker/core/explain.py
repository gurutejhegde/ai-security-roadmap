def generate_explanation(warnings: list[str], profile: str, score: int) -> str:
    """
    Converts raw technical indicators and warning flags into a friendly,
    plain-English cybersecurity explanation.
    """
    if score >= 90:
        return (
            "Excellent security posture. Your password behaves like a randomly generated "
            "string of characters. It contains no recognizable words, sequences, or spatial keyboard "
            "walks, making it highly resistant to dictionary, rule-based, and brute-force attacks."
        )
        
    explanations = []
    
    # Profile specific messages
    if profile == "Weak Classic":
        explanations.append("This password is exceptionally weak, short, or extremely common.")
    elif profile == "Human Pattern-Based":
        explanations.append(
            "Your password follows a common human habit, such as combining a name or dictionary word "
            "with a symbol and numbers (e.g., 'Word@123'). Attackers configure their tools to test "
            "these specific templates first, rendering raw mathematical entropy ineffective."
        )
    elif profile == "Keyboard Walk":
        explanations.append(
            "You have used sequential keyboard paths (like 'qwerty' or 'asdf'). Hackers use spatial "
            "dictionaries that check keyboard lines, diagonals, and adjacent keys. These keys are not random."
        )
    elif profile == "Repetitive/Sequential":
        explanations.append(
            "The password contains simple repeating characters or consecutive sequences (like '123' or 'abc'). "
            "These drastically simplify brute-force attacks by shrinking the search space."
        )
        
    # Warning specific explanations
    has_common = any("common password" in w.lower() for w in warnings)
    has_leaked = any("breached" in w.lower() or "leaked" in w.lower() for w in warnings)
    has_short = any("short" in w.lower() for w in warnings)
    has_dict = any("dictionary" in w.lower() or "common word" in w.lower() for w in warnings)
    
    if has_common or has_leaked:
        explanations.append(
            "CRITICAL: This password has been exposed in public data breaches. Attackers compile millions "
            "of these breached passwords into 'rainbow tables' and wordlists. No matter how long or complex "
            "it seems, if it is leaked, it can be cracked instantly in a lookup attack."
        )
    elif has_short:
        explanations.append(
            "Its short length is its primary vulnerability. Even with symbols and numbers, any password "
            "under 8 characters can be brute-forced in minutes on standard consumer hardware."
        )
    elif has_dict:
        explanations.append(
            "Using dictionary words (even with numbers appended) makes your password vulnerable to "
            "dictionary attacks. Modern cracking systems can check billions of word combinations and "
            "common substitutions (like '3' for 'e') per second."
        )
        
    if not explanations:
        explanations.append(
            "While your password has some complexity, it has patterns that attackers can easily guess. "
            "Consider replacing it with a generated random password or a multi-word passphrase."
        )
        
    return " ".join(explanations)
