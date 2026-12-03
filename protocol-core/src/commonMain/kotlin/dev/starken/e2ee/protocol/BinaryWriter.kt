package dev.starken.e2ee.protocol

/**
 * Детерминиран бинарен енкодер: big-endian, фиксирани дължини за скаларите и u32 length prefix
 * за всяко поле с променлива дължина. Без reflection, без текстови формати.
 */
public class BinaryWriter(initialCapacity: Int = 128) {
    private var buffer = ByteArray(maxOf(initialCapacity, 16))

    public var size: Int = 0
        private set

    public fun u8(value: Int) {
        require(value in 0..0xFF) { "u8 out of range" }
        ensure(1)
        buffer[size++] = value.toByte()
    }

    public fun u16(value: Int) {
        require(value in 0..0xFFFF) { "u16 out of range" }
        ensure(2)
        buffer[size++] = (value ushr 8).toByte()
        buffer[size++] = value.toByte()
    }

    public fun u32(value: Long) {
        require(value in 0..0xFFFF_FFFFL) { "u32 out of range" }
        ensure(4)
        for (shift in 24 downTo 0 step 8) buffer[size++] = (value ushr shift).toByte()
    }

    /** Само неотрицателни стойности (epoch, counters). */
    public fun u64(value: Long) {
        require(value >= 0) { "u64 must be non-negative" }
        ensure(8)
        for (shift in 56 downTo 0 step 8) buffer[size++] = (value ushr shift).toByte()
    }

    /** Фиксирана дължина — дължината се определя от формата, не от потока. */
    public fun bytes(value: ByteArray) {
        ensure(value.size)
        value.copyInto(buffer, size)
        size += value.size
    }

    /** u32 дължина + съдържание. */
    public fun lengthPrefixed(value: ByteArray) {
        u32(value.size.toLong())
        bytes(value)
    }

    public fun toByteArray(): ByteArray = buffer.copyOf(size)

    /** Занулява вътрешния буфер — извиквай, когато в него е имало секретен материал. */
    public fun wipe() {
        buffer.fill(0)
        size = 0
    }

    private fun ensure(extra: Int) {
        val needed = size + extra
        check(needed >= 0) { "buffer overflow" }
        if (needed > buffer.size) buffer = buffer.copyOf(maxOf(needed, buffer.size * 2))
    }
}

