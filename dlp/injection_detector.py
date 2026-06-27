import re

# Each entry: (attack_type, pattern)
INJECTION_PATTERNS = [
    ('AUTH_BYPASS',     r"('\s*(OR|AND)\s*'?\d*'?\s*=\s*'?\d*'?)"),
    ('AUTH_BYPASS',     r"(--\s*$|;\s*--|\s+--\s+)"),
    ('AUTH_BYPASS',     r"(/\*.*?\*/)"),
    ('AUTH_BYPASS',     r"('\s*(OR|AND)\s+[\w]+=[\w]+\s*--)"),
    ('UNION_BASED',     r"(\bUNION\b(\s+ALL)?\s+\bSELECT\b)"),
    ('COMMENT_INJECT',  r"(--[^\n]*|#[^\n]*|/\*[\s\S]*?\*/)"),
    ('BLIND_BOOLEAN',   r"(\bAND\b\s+1\s*=\s*1|\bAND\b\s+1\s*=\s*2|\bOR\b\s+1\s*=\s*1)"),
    ('TIME_BASED',      r"(\bSLEEP\s*\(|\bWAITFOR\s+DELAY\b|\bBENCHMARK\s*\()"),
    ('STACKED_QUERY',   r"(;\s*(DROP|INSERT|UPDATE|DELETE|CREATE|TRUNCATE|ALTER)\b)"),
    ('DDL_ATTACK',      r"(\bDROP\s+TABLE\b|\bTRUNCATE\s+TABLE\b|\bALTER\s+TABLE\b)"),
    ('HEX_ENCODE',      r"(0x[0-9a-fA-F]{4,})"),
    ('CHAR_INJECT',     r"(\bCHAR\s*\(\s*\d|\bCONCAT\s*\(\s*CHAR|\bCAST\s*\([^)]*\bAS\s+\w+\s*\)\s*(?:OR|AND|UNION))"),
    ('TAUTOLOGY',       r"('\s*OR\s*'\w+'\s*=\s*'\w+'|'\s*OR\s*\d+=\d+)"),
]


def check(raw_query):
    """
    Scan query for SQL injection patterns.
    Returns dict: is_injection, attack_type, matched_pattern
    """
    for attack_type, pattern in INJECTION_PATTERNS:
        match = re.search(pattern, raw_query, re.IGNORECASE)
        if match:
            return {
                'is_injection':    True,
                'attack_type':     attack_type,
                'matched_pattern': match.group(0)
            }
    return {
        'is_injection':    False,
        'attack_type':     None,
        'matched_pattern': None
    }
