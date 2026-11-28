package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.SecretBytes

/** Ключ за съобщение с номер [number]; [seed] се разгръща през [RatchetKdf.expandMessageKey]. */
public class ChainMessage(public val number: Long, public val seed: SecretBytes)

/**
 * Резултат от [RatchetChain.advanceTo]. Нищо не е записано в оригиналната верига:
 * извикващият прави commit (chainAfter + skipped -> кеш) САМО след успешен AEAD decrypt,
 * иначе извиква [close] и състоянието остава непроменено (spec §6.4, стъпки 4–5).
 */
public class ChainAdvance(
    public val chainAfter: RatchetChain,
    public val skipped: List<ChainMessage>,
    public val message: ChainMessage,
) : AutoCloseable {
    override fun close() {
        chainAfter.close()
        skipped.forEach { it.seed.wipe() }
        message.seed.wipe()
    }
}

/** Резултат от [RatchetChain.skipTo]: веригата след пропускането и ключовете на пропуснатите съобщения. */
public class ChainSkip(
    public val chainAfter: RatchetChain,
    public val skipped: List<ChainMessage>,
) : AutoCloseable {
    override fun close() {
        chainAfter.close()
        skipped.forEach { it.seed.wipe() }
    }
}

/** Симетрична верига (CKs или CKr). [counter] е номерът на СЛЕДВАЩОТО съобщение (Ns / Nr). */
public class RatchetChain(chainKey: SecretBytes, counter: Long = 0L) : AutoCloseable {
    private var key: SecretBytes = chainKey

    public var counter: Long = counter
        private set

    init {
        require(counter >= 0) { "counter must be non-negative" }
    }

    public fun copy(): RatchetChain = RatchetChain(key.copy(), counter)

    /** Само за сериализация на състоянието (в модула). Не пази референцията извън [block]. */
    internal fun <R> withKeyBytes(block: (ByteArray) -> R): R = key.withBytes(block)

    /** Изпращане: връща ключа за текущия номер и придвижва веригата. */
    public fun step(kdf: RatchetKdf): ChainMessage {
        check(counter < Long.MAX_VALUE) { "chain exhausted" }
        val s = kdf.chainStep(key)
        val number = counter
        key.wipe()
        key = s.nextChainKey
        counter = number + 1
        return ChainMessage(number, s.messageSeed)
    }

    /**
     * Получаване на съобщение с номер [target] върху КОПИЕ на веригата.
     * Номера под [counter] се обслужват от кеша за пропуснати ключове, не от веригата.
     */
    public fun advanceTo(target: Long, maxSkip: Int, kdf: RatchetKdf): ChainAdvance {
        if (target < 0) throw ProtocolError.MalformedPacket()
        if (target < counter) throw ProtocolError.ReplayDetected()
        val gap = target - counter
        if (gap > maxSkip) throw ProtocolError.SkippedWindowExceeded(gap, maxSkip)

        val work = copy()
        val skipped = ArrayList<ChainMessage>(gap.toInt())
        try {
            repeat(gap.toInt()) { skipped += work.step(kdf) }
            val message = work.step(kdf)
            return ChainAdvance(work, skipped, message)
        } catch (t: Throwable) {
            skipped.forEach { it.seed.wipe() }
            work.close()
            throw t
        }
    }

    /**
     * Извежда ключовете за номера в [counter, target) върху КОПИЕ (за да се запазят пропуснатите съобщения на
     * стара верига при DH ratchet стъпка; [target] е PN от header-а). Ако [target] <= [counter], няма какво да се пропуска.
     */
    public fun skipTo(target: Long, maxSkip: Int, kdf: RatchetKdf): ChainSkip {
        if (target < 0) throw ProtocolError.MalformedPacket()
        val gap = if (target > counter) target - counter else 0L
        if (gap > maxSkip) throw ProtocolError.SkippedWindowExceeded(gap, maxSkip)
        val work = copy()
        val skipped = ArrayList<ChainMessage>(gap.toInt())
        try {
            repeat(gap.toInt()) { skipped += work.step(kdf) }
            return ChainSkip(work, skipped)
        } catch (t: Throwable) {
            skipped.forEach { it.seed.wipe() }
            work.close()
            throw t
        }
    }

    override fun close(): Unit = key.wipe()
}
