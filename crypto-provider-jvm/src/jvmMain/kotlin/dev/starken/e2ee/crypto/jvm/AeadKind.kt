package dev.starken.e2ee.crypto.jvm

public enum class AeadKind(internal val transformation: String, internal val keyAlgorithm: String, internal val suiteId: Int) {
    AES_256_GCM("AES/GCM/NoPadding", "AES", 1),
    CHACHA20_POLY1305("ChaCha20-Poly1305", "ChaCha20", 2),
}
