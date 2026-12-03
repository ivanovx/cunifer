package dev.starken.e2ee.crypto

public interface HmacSha256 {
    public fun mac(key: ByteArray, data: ByteArray): ByteArray
}
