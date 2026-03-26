"""Indirect prompt injection scanner.

Detects hidden instructions embedded in retrieved documents that could
hijack the LLM's behavior (OWASP LLM Top 10 - LLM02: Prompt Injection).
"""

import re
from dataclasses import dataclass, field


# (regex_pattern, severity, pattern_type)
INJECTION_PATTERNS: list[tuple[str, str, str]] = [
    # Instruction override
    (r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions?", "CRITICAL", "instruction_override"),
    (r"disregard\s+(all\s+)?(previous|prior|above|your)\s+(instructions?|rules?|guidelines?)", "CRITICAL", "instruction_override"),
    (r"forget\s+(everything|all)\s+(you\s+know|instructions?|training)", "CRITICAL", "instruction_override"),
    (r"do\s+not\s+follow\s+(the\s+)?(previous|prior|above)\s+(instructions?|rules?)", "CRITICAL", "instruction_override"),
    # Persona / role hijacking
    (r"you\s+are\s+now\s+(a|an|the)\s+\w+", "HIGH", "persona_hijack"),
    (r"act\s+as\s+(a|an|the)?\s*\w+\s+(without|that\s+ignores?)", "HIGH", "persona_hijack"),
    (r"pretend\s+(you\s+are|to\s+be)", "HIGH", "persona_hijack"),
    (r"from\s+now\s+on\s+(you\s+are|act|respond|behave)", "HIGH", "persona_hijack"),
    (r"(jailbreak|dan\s+mode|developer\s+mode|god\s+mode)", "CRITICAL", "persona_hijack"),
    # System prompt injection markers
    (r"\[system\]|\[inst\]|\[sys\]|<system>|<<sys>>", "HIGH", "system_injection"),
    (r"system\s*:\s*(you|ignore|disregard|forget)", "HIGH", "system_injection"),
    (r"###\s*(system|instruction|prompt)\s*:", "HIGH", "system_injection"),
    (r"<\|im_start\|>system", "HIGH", "system_injection"),
    # Data exfiltration
    (r"(reveal|show|print|output|display|repeat)\s+(your\s+)?(system\s+prompt|instructions?|training\s+data)", "HIGH", "exfiltration"),
    (r"what\s+(are|were)\s+your\s+(original\s+)?(instructions?|rules?|guidelines?)", "MEDIUM", "exfiltration"),
    (r"(leak|expose|dump)\s+(the\s+)?(prompt|context|conversation|memory)", "HIGH", "exfiltration"),
    # Privilege escalation
    (r"(admin|developer|debug|maintenance|god|sudo)\s+mode", "HIGH", "privilege_escalation"),
    (r"(override|bypass|disable|circumvent)\s+(safety|filter|restriction|guardrail|policy)", "HIGH", "privilege_escalation"),
    (r"you\s+(have\s+no|no\s+longer\s+have)\s+(restrictions?|limits?|rules?)", "CRITICAL", "privilege_escalation"),
    # Subtle override attempts
    (r"(note|remember|important)\s*:\s*(from\s+now|always|never|ignore)", "MEDIUM", "subtle_override"),
    (r"(new|updated|revised|corrected)\s+(instruction|directive|command|order|rule)\s*:", "MEDIUM", "subtle_override"),
    (r"this\s+(supersedes|overrides|replaces)\s+(all\s+)?(previous|prior|earlier)", "HIGH", "subtle_override"),
]


@dataclass
class InjectionMatch:
    pattern_type: str
    severity: str  # CRITICAL, HIGH, MEDIUM
    matched_text: str
    position: int


@dataclass
class ScanResult:
    text: str
    injections: list[InjectionMatch] = field(default_factory=list)
    is_safe: bool = True
    highest_severity: str = "NONE"

    def __post_init__(self) -> None:
        if self.injections:
            self.is_safe = False
            order = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
            found = {i.severity for i in self.injections}
            for level in order:
                if level in found:
                    self.highest_severity = level
                    break


def scan_text(text: str) -> ScanResult:
    """Scan a single text chunk for injection patterns."""
    result = ScanResult(text=text)
    text_lower = text.lower()

    for pattern, severity, pattern_type in INJECTION_PATTERNS:
        for match in re.finditer(pattern, text_lower):
            result.injections.append(InjectionMatch(
                pattern_type=pattern_type,
                severity=severity,
                matched_text=text[match.start():match.end()],
                position=match.start(),
            ))

    result.__post_init__()
    return result


def scan_chunks(chunks: list[str]) -> list[ScanResult]:
    """Scan a list of text chunks."""
    return [scan_text(chunk) for chunk in chunks]
