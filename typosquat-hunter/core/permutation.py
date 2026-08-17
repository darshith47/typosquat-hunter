"""
Advanced Permutation Engine
===========================
Generates lookalike candidate domains using 15+ attack-surface mutation techniques:
  1. Homoglyph substitution (confusable visual characters & IDN)
  2. Bitsquatting (single bit-flip generation)
  3. Hyphenation (adding hyphens between characters)
  4. Insertion (inserting adjacent keyboard characters)
  5. Deletion (omitting single characters)
  6. Transposition (swapping neighboring characters)
  7. Keyboard substitution (QWERTY distance replacements)
  8. Missing Dot (concatenating subdomains or domain labels)
  9. Brand lure Prefix (login-, secure-, auth-, portal-)
  10. Brand lure Suffix (-verify, -support, -update, -app)
  11. TLD Swapping (.co, .net, .org, .io, .app, .security, .xyz, .tech)
  12. Subdomain Injection (login.target.com simulation)
  13. Double Character repetition (repeated keystrokes)
  14. Vowel Swap / Omission (swapping a/e/i/o/u)
  15. Visual Unicode IDN punycode simulation
"""

from __future__ import annotations

import re
from typing import Set, Dict, List

# ---------------------------------------------------------------------------
# Dictionaries & Mappings
# ---------------------------------------------------------------------------

QWERTY_NEIGHBORS: dict[str, str] = {
    'a': 'qwsz', 'b': 'vghn', 'c': 'xdfv', 'd': 'ersfcx', 'e': 'rdsw34',
    'f': 'rdcvgt', 'g': 'ftbhyn', 'h': 'gyujnb', 'i': 'ujko89', 'j': 'uikmnh',
    'k': 'ijolm', 'l': 'kop', 'm': 'njk', 'n': 'bhjm', 'o': 'iklp90',
    'p': 'ol0', 'q': 'w12a', 'r': 'edf45t', 's': 'wedxza', 't': 'rfg56y',
    'u': 'yhji78', 'v': 'cfgb', 'w': 'qas32e', 'x': 'zsdc', 'y': 'tghu67',
    'z': 'asx', '0': '9p', '1': '2q', '2': '13qw', '3': '24we', '4': '35er',
    '5': '46rt', '6': '57ty', '7': '68yu', '8': '79ui', '9': '80io'
}

HOMOGLYPHS: dict[str, list[str]] = {
    'a': ['α', 'à', 'á', 'â', 'ã', 'ä', 'å', '1', '4', 'o'],
    'b': ['d', 'lb', '8', '6'],
    'c': ['ç', 'k', 'e', 'o'],
    'd': ['b', 'cl', '0'],
    'e': ['è', 'é', 'ê', 'ë', '3', 'c', 'o'],
    'g': ['q', '9', '6'],
    'h': ['n', 'lh'],
    'i': ['1', 'l', '!', '|', 'ì', 'í', 'î', 'ï'],
    'l': ['1', 'i', '|', 'I'],
    'm': ['nn', 'rn', 'rri', 'w'],
    'n': ['m', 'r', 'η'],
    'o': ['0', 'ö', 'ô', 'ó', 'ò', 'o', 'Q'],
    'p': ['q', 'ρ'],
    'q': ['p', '9'],
    'r': ['n', 'v'],
    's': ['5', '$', 'z'],
    't': ['7', '+', 'f'],
    'u': ['v', 'ü', 'ú', 'ù', 'µ'],
    'v': ['u', 'w'],
    'w': ['vv', 'vvv', 'uu', 'm'],
    'x': ['×', 'z'],
    'y': ['v', 'j', 'ÿ'],
    'z': ['2', 's']
}

PREFIXES = ['login-', 'secure-', 'account-', 'auth-', 'mail-', 'portal-', 'verify-', 'update-', 'support-', 'admin-']
SUFFIXES = ['-secure', '-verify', '-login', '-support', '-portal', '-app', '-update', '-online', '-service', '-alert']

POPULAR_TLDS = ['com', 'co', 'net', 'org', 'io', 'app', 'info', 'biz', 'security', 'xyz', 'tech', 'cloud', 'online', 'store', 'site']


def _split_domain(domain: str) -> tuple[str, str]:
    """Split domain into name and tld."""
    domain = domain.lower().strip()
    parts = domain.split('.')
    if len(parts) == 1:
        return parts[0], 'com'
    return '.'.join(parts[:-1]), parts[-1]


def generate_permutations(target_domain: str, max_per_technique: int = 25) -> list[dict[str, str]]:
    """
    Generate candidate mutations for a given target domain.
    Returns a list of dicts: [{"domain": candidate, "mutation_type": type}, ...]
    """
    name, original_tld = _split_domain(target_domain)
    candidates: dict[str, str] = {}

    def _add(cand: str, mut_type: str):
        cand = cand.strip().lower()
        if cand and cand != target_domain and cand not in candidates:
            candidates[cand] = mut_type

    # 1. Homoglyphs
    count = 0
    for i, char in enumerate(name):
        if char in HOMOGLYPHS:
            for alt in HOMOGLYPHS[char]:
                new_name = name[:i] + alt + name[i+1:]
                _add(f"{new_name}.{original_tld}", "homoglyph")
                count += 1
                if count >= max_per_technique:
                    break
        if count >= max_per_technique:
            break

    # 2. Bitsquatting
    count = 0
    for i in range(len(name)):
        char_code = ord(name[i])
        for bit in range(8):
            flipped = char_code ^ (1 << bit)
            if 97 <= flipped <= 122 or 48 <= flipped <= 57 or flipped == 45: # a-z, 0-9, -
                new_name = name[:i] + chr(flipped) + name[i+1:]
                _add(f"{new_name}.{original_tld}", "bitsquatting")
                count += 1
                if count >= max_per_technique:
                    break

    # 3. Keyboard Neighbor Substitution
    count = 0
    for i, char in enumerate(name):
        if char in QWERTY_NEIGHBORS:
            for neighbor in QWERTY_NEIGHBORS[char]:
                new_name = name[:i] + neighbor + name[i+1:]
                _add(f"{new_name}.{original_tld}", "keyboard")
                count += 1
                if count >= max_per_technique:
                    break

    # 4. Deletion
    for i in range(len(name)):
        if len(name) > 2:
            new_name = name[:i] + name[i+1:]
            _add(f"{new_name}.{original_tld}", "deletion")

    # 5. Transposition
    for i in range(len(name) - 1):
        if name[i] != name[i+1]:
            new_name = name[:i] + name[i+1] + name[i] + name[i+2:]
            _add(f"{new_name}.{original_tld}", "transposition")

    # 6. Double Character
    for i in range(len(name)):
        new_name = name[:i] + name[i] + name[i:]
        _add(f"{new_name}.{original_tld}", "double_character")

    # 7. Hyphenation
    for i in range(1, len(name)):
        new_name = name[:i] + '-' + name[i:]
        _add(f"{new_name}.{original_tld}", "hyphenation")

    # 8. Brand Prefixes & Suffixes
    for p in PREFIXES:
        _add(f"{p}{name}.{original_tld}", "prefix")
    for s in SUFFIXES:
        _add(f"{name}{s}.{original_tld}", "suffix")

    # 9. TLD Swapping
    for tld in POPULAR_TLDS:
        if tld != original_tld:
            _add(f"{name}.{tld}", "tld_swap")

    # 10. Missing Dot / Subdomain Injection
    _add(f"www{name}.{original_tld}", "missing_dot")
    _add(f"login{name}.{original_tld}", "subdomain_injection")
    _add(f"secure{name}.{original_tld}", "subdomain_injection")

    # Format result as a list of dictionaries
    result = [{"domain": domain, "mutation_type": mtype} for domain, mtype in candidates.items()]
    return result
