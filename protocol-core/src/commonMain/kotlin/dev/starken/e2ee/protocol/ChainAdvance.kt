package dev.starken.e2ee.protocol

/**
 * Резултат от [RatchetChain.advanceTo]. Commit се прави само след успешен AEAD decrypt,
 * иначе извикващият затваря резултата и оставя състоянието непроменено.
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
