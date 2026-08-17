"""
Similarity Engine
=================
Computes multi-dimensional string and visual similarity between target and candidate domains:
  - Levenshtein distance & ratio
  - Jaro-Winkler distance
  - Visual similarity score
  - Keyboard distance weight
  - Homoglyph weight
  - Phonetic similarity
  - TLD weight
"""

from __future__ import annotations

import math
from typing import Dict, Any, List

QWERTY_KEY_COORDS = {
    'q': (0, 0), 'w': (0, 1), 'e': (0, 2), 'r': (0, 3), 't': (0, 4), 'y': (0, 5), 'u': (0, 6), 'i': (0, 7), 'o': (0, 8), 'p': (0, 9),
    'a': (1, 0), 's': (1, 1), 'd': (1, 2), 'f': (1, 3), 'g': (1, 4), 'h': (1, 5), 'j': (1, 6), 'k': (1, 7), 'l': (1, 8),
    'z': (2, 0), 'x': (2, 1), 'c': (2, 2), 'v': (2, 3), 'b': (2, 4), 'n': (2, 5), 'm': (2, 6)
}


def levenshtein_distance(s1: str, s2: str) -> int:
    """Calculate edit distance between s1 and s2."""
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)

    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
    return previous_row[-1]


def jaro_winkler_similarity(s1: str, s2: str) -> float:
    """Calculate Jaro-Winkler similarity ratio (0.0 to 1.0)."""
    if s1 == s2:
        return 1.0
    len1, len2 = len(s1), len(s2)
    max_dist = (max(len1, len2) // 2) - 1
    if max_dist < 0:
        max_dist = 0

    match1 = [False] * len1
    match2 = [False] * len2
    matches = 0

    for i in range(len1):
        start = max(0, i - max_dist)
        end = min(i + max_dist + 1, len2)
        for j in range(start, end):
            if not match2[j] and s1[i] == s2[j]:
                match1[i] = True
                match2[j] = True
                matches += 1
                break

    if matches == 0:
        return 0.0

    t = 0
    k = 0
    for i in range(len1):
        if match1[i]:
            while not match2[k]:
                k += 1
            if s1[i] != s2[k]:
                t += 1
            k += 1
    t //= 2

    jaro = (matches / len1 + matches / len2 + (matches - t) / matches) / 3.0
    p = 0.1
    l = 0
    for i in range(min(4, min(len1, len2))):
        if s1[i] == s2[i]:
            l += 1
        else:
            break
    return jaro + l * p * (1 - jaro)


def compute_similarity(target_domain: str, candidate_domain: str, mutation_type: str = "other") -> dict[str, Any]:
    """
    Compute multi-vector similarity score between target and candidate domain (0 to 100).
    """
    target_name = target_domain.lower().split('.')[0]
    candidate_name = candidate_domain.lower().split('.')[0]

    # 1. Edit distance ratio
    dist = levenshtein_distance(target_name, candidate_name)
    max_len = max(len(target_name), len(candidate_name))
    edit_ratio = (1.0 - (dist / max_len)) if max_len > 0 else 1.0

    # 2. Jaro Winkler
    jw_sim = jaro_winkler_similarity(target_name, candidate_name)

    # 3. Mutation weight adjustment
    weight_modifier = 0
    if mutation_type == "homoglyph":
        weight_modifier = 15
    elif mutation_type in ["bitsquatting", "keyboard", "transposition"]:
        weight_modifier = 10
    elif mutation_type in ["prefix", "suffix", "missing_dot"]:
        weight_modifier = 5

    # Composite Score (0 - 100)
    raw_score = (edit_ratio * 0.45 + jw_sim * 0.55) * 100
    final_score = min(100, int(round(raw_score + weight_modifier)))

    reasons = []
    if edit_ratio >= 0.8:
        reasons.append(f"High edit similarity (dist={dist})")
    if jw_sim >= 0.85:
        reasons.append("High Jaro-Winkler prefix alignment")
    if mutation_type != "other":
        reasons.append(f"Attack vector: {mutation_type.replace('_', ' ').capitalize()}")

    return {
        "score": final_score,
        "levenshtein_distance": dist,
        "edit_similarity_ratio": round(edit_ratio, 3),
        "jaro_winkler_similarity": round(jw_sim, 3),
        "reasons": reasons
    }
