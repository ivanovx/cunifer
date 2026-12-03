package dev.starken.e2ee.protocol.storage

public class BlobRow(public val table: String, public val key: String, value: ByteArray) {
    private val valueBytes: ByteArray = value.copyOf()

    public val value: ByteArray get() = valueBytes.copyOf()
}
