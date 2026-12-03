package dev.starken.e2ee.crypto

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
