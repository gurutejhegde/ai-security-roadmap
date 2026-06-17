from dataclasses import dataclass, field
from typing import List, Dict, Any

@dataclass
class PasswordReport:
    """
    Structured container holding the full results of a password security audit.
    None of these fields store the raw password.
    """
    raw_password_len: int
    score: int  # 0 to 100
    confidence: int  # 0 to 100 representing assessment depth/certainty
    raw_entropy: float  # Shannon entropy in bits
    effective_entropy: float  # Adjusted entropy accounting for human patterns
    profile: str  # E.g. "Randomly Generated", "Human Pattern-Based"
    warnings: List[str] = field(default_factory=list)
    positives: List[str] = field(default_factory=list)
    dna: Dict[str, float] = field(default_factory=dict)  # DNA percentages
    crack_times: Dict[str, str] = field(default_factory=dict)  # Attack speed -> human readable time
    attack_simulations: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    suggestion: str = ""  # Recommended stronger alternative password or passphrase
    explanation: str = ""  # Plain-English translation of why warnings were triggered
