"""
Similarity Score Configuration
================================
All weights and thresholds for computing the Similarity Score (0–100).

Similarity measures how closely a candidate domain resembles the legitimate
target domain.  It does NOT include DNS, MX, RDAP, TLS, or reputation signals
— those belong to the Risk Score.

Methodology
-----------
1. Compute normalised Levenshtein distance between the bare domain labels
   (without TLD).  Distance 0 → contribution of DISTANCE_WEIGHT (max);
   increasing distance reduces the contribution proportionally.
2. Apply bonus points for detected mutation techniques (homoglyph, keyboard
   substitution, etc.).  These can only raise the score, not lower it beyond
   the distance component.
3. Apply a TLD_SAME_BONUS if the candidate shares the same TLD.
4. Cap the final result at 100.

All weights here are the single source of truth.  Do not hardcode values
elsewhere in the codebase.
"""

# ---------------------------------------------------------------------------
# Distance component
# ---------------------------------------------------------------------------

# Maximum score contribution from edit-distance alone (0–100 scale).
# When Levenshtein distance is 0, this entire weight is awarded.
DISTANCE_WEIGHT: int = 70

# Ceiling on edit distance considered "meaningfully similar".
# Candidates with distance > this get 0 from the distance component.
MAX_SIMILAR_DISTANCE: int = 8

# ---------------------------------------------------------------------------
# Mutation bonus points (additive, capped at 100 total)
# ---------------------------------------------------------------------------

# Bonuses are awarded when a specific mutation technique is detected.
# They represent the extra visual deceptiveness of the technique.

MUTATION_BONUSES: dict = {
    "homoglyph_substitution":       15,   # e.g. rn → m, 0 → O, 1 → l
    "keyboard_neighbor":            10,   # e.g. payoal → paypal (adjacent key)
    "character_duplication":         8,   # e.g. paaypal
    "adjacent_transposition":        8,   # e.g. paypla
    "character_substitution":        8,   # generic letter swap
    "character_deletion":            6,   # e.g. paypl
    "character_insertion":           5,   # e.g. paaypal (extra insert)
    "hyphenation":                   5,   # e.g. pay-pal
    "word_addition_prefix":          4,   # e.g. mypaypal, securepaypal
    "word_addition_suffix":          4,   # e.g. paypallogin, palpayment
    "tld_variation":                 3,   # Different TLD, same SLD
    "subdomain_abuse":               3,   # paypal.evil.com
    "other":                         2,
}

# ---------------------------------------------------------------------------
# TLD bonus
# ---------------------------------------------------------------------------

# Bonus points when the candidate uses the same TLD as the target.
# Rationale: same-TLD candidates are more convincing to users.
TLD_SAME_BONUS: int = 8

# Penalty when the TLD differs (subtracted after bonuses).
TLD_DIFFERENT_PENALTY: int = 0   # Currently 0; adjust if desired.

# ---------------------------------------------------------------------------
# Score bands (for display labels only — do not use for logic)
# ---------------------------------------------------------------------------

SIMILARITY_BANDS: dict = {
    "Very High": (85, 100),
    "High":      (70,  84),
    "Medium":    (50,  69),
    "Low":       (25,  49),
    "Very Low":  (0,   24),
}
