package dev.starken.e2ee.crypto

/** Малки помощни функции за плоските бинарни формати, използвани в протокола. */
public object Bytes {
    public fun concat(vararg parts: ByteArray): ByteArray {
        var total = 0
        for (p in parts) total += p.size
        val out = ByteArray(total)
        var offset = 0
        for (p in parts) {
            p.copyInto(out, offset)
            offset += p.size
        }
        return out
    }

    public fun u16be(value: Int): ByteArray {
        require(value in 0..0xFFFF) { "u16 out of range" }
        return byteArrayOf((value ushr 8).toByte(), value.toByte())
    }

    public fun u32be(value: Int): ByteArray =
        byteArrayOf(
            (value ushr 24).toByte(),
            (value ushr 16).toByte(),
            (value ushr 8).toByte(),
            value.toByte(),
        )

    public fun u64be(value: Long): ByteArray = ByteArray(8) { i -> (value ushr (56 - 8 * i)).toByte() }
}

/** Сравнения, чието време не зависи от съдържанието. */
public object ConstantTime {
    public fun contentEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) diff = diff or (a[i].toInt() xor b[i].toInt())
        return diff == 0
    }

    public fun isAllZero(a: ByteArray): Boolean {
        var acc = 0
        for (b in a) acc = acc or b.toInt()
        return acc == 0
    }
}
