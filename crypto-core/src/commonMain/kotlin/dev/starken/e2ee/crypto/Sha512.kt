package dev.starken.e2ee.crypto

/** SHA-512 (fingerprints, safety numbers — съвместимо със Signal). Не се ползва като KDF или MAC. */
public interface Sha512 {
    public fun digest(data: ByteArray): ByteArray
}
