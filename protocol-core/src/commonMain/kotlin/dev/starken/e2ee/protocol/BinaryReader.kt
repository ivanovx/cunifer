package dev.starken.e2ee.protocol

/**
 * Строг декодер за недоверени данни. Дължините се валидират преди заделяне на памет.
 */
public class BinaryReader(private val buffer: ByteArray) {
    private var position = 0

    public val remaining: Int get() = buffer.size - position

    public fun u8(): Int {
        need(1)
        return buffer[position++].toInt() and 0xFF
    }

    public fun u16(): Int {
        need(2)
        val hi = buffer[position++].toInt() and 0xFF
        val lo = buffer[position++].toInt() and 0xFF
        return (hi shl 8) or lo
    }

    public fun u32(): Long {
        need(4)
        var value = 0L
        repeat(4) { value = (value shl 8) or (buffer[position++].toLong() and 0xFF) }
        return value
    }

    public fun u64(): Long {
        need(8)
        var value = 0L
        repeat(8) { value = (value shl 8) or (buffer[position++].toLong() and 0xFF) }
        if (value < 0) throw ProtocolError.MalformedPacket()
        return value
    }

    public fun bytes(length: Int): ByteArray {
        need(length)
        val out = buffer.copyOfRange(position, position + length)
        position += length
        return out
    }

    public fun lengthPrefixed(maxLength: Int): ByteArray {
        val length = u32()
        if (length > maxLength || length > remaining) throw ProtocolError.MalformedPacket()
        return bytes(length.toInt())
    }

    /** Отхвърля trailing байтове: кодирането е канонично. */
    public fun requireFullyConsumed() {
        if (remaining != 0) throw ProtocolError.MalformedPacket()
    }

    private fun need(count: Int) {
        if (count < 0 || count > remaining) throw ProtocolError.MalformedPacket()
    }
}
