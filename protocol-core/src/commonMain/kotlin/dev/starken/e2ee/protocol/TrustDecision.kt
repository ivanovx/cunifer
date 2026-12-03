package dev.starken.e2ee.protocol

public enum class TrustDecision {
    /** Не сме виждали идентичност за този потребител (TOFU). */
    FIRST_USE,

    /** Съвпада със запазената (и двата ключа). */
    TRUSTED,

    /** Различава се от запазената — изисква изрично решение, никога тихо презаписване. */
    UNTRUSTED_CHANGED_KEY,
}
