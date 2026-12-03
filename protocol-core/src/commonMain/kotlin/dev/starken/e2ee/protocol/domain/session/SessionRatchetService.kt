package dev.starken.e2ee.protocol.domain.session

import dev.starken.e2ee.crypto.CryptoException
import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.SecretBytes
import dev.starken.e2ee.protocol.MessageCipher
import dev.starken.e2ee.protocol.PairwiseContext
import dev.starken.e2ee.protocol.PeerAddress
import dev.starken.e2ee.protocol.ProtocolError
import dev.starken.e2ee.protocol.ProtocolLimits
import dev.starken.e2ee.protocol.RatchetChain
import dev.starken.e2ee.protocol.RatchetKdf
import dev.starken.e2ee.protocol.SessionState
import dev.starken.e2ee.protocol.SkippedKeyCache
import dev.starken.e2ee.protocol.WirePacket

internal class SkippedEntry(val keyId: ByteArray, val number: Long, val seed: SecretBytes)

internal class ConsumedKey(val scope: String, val keyId: ByteArray, val counter: Long)

internal class SessionOutcome(
    val plaintext: ByteArray,
    val newState: SessionState?,
    val skipped: List<SkippedEntry>,
    val consumed: ConsumedKey?,
) : AutoCloseable {
    override fun close() {
        newState?.close()
        skipped.forEach { it.seed.wipe() }
    }
}

internal class SessionRatchetService(
    private val suite: CryptoSuite,
    private val kdf: RatchetKdf,
    private val cipher: MessageCipher,
    private val skippedKeys: SkippedKeyCache,
    private val limits: ProtocolLimits,
) {
    fun encrypt(
        session: SessionState,
        plaintext: ByteArray,
        context: PairwiseContext,
        appContext: ByteArray,
    ): WirePacket {
        val chain = checkNotNull(session.sendChain) { "session has no sending chain" }
        return cipher.seal(
            chain.step(kdf),
            session.dhSelf.publicKey,
            session.previousSendChainLength,
            plaintext,
            context,
            appContext,
        )
    }

    suspend fun decrypt(
        local: PeerAddress,
        session: SessionState,
        packet: WirePacket,
        appContext: ByteArray,
    ): SessionOutcome {
        val context = PairwiseContext(session.remote, local, session.remoteIdentityDhKey, session.localIdentityDhKey)
        val keyId = packet.ratchetKey.copyBytes()

        val cached = skippedKeys.get(session.sessionId, keyId, packet.counter)
        if (cached != null) {
            try {
                val plaintext = cipher.open(cached, packet, context, appContext)
                return SessionOutcome(plaintext, null, emptyList(), ConsumedKey(session.sessionId, keyId, packet.counter))
            } finally {
                cached.wipe()
            }
        }

        val work = session.copy()
        val skipped = ArrayList<SkippedEntry>()
        try {
            if (work.recvChain == null || work.dhRemote != packet.ratchetKey) {
                dhRatchet(work, packet, skipped)
            }
            val chain = checkNotNull(work.recvChain)
            val advance = chain.advanceTo(packet.counter, limits.maxSkippedMessagesPerChain, kdf)
            var committed = false
            try {
                val plaintext = cipher.open(advance.message.seed, packet, context, appContext)
                advance.skipped.forEach { skipped += SkippedEntry(keyId, it.number, it.seed) }
                chain.close()
                work.recvChain = advance.chainAfter
                advance.message.seed.wipe()
                work.pending = null
                committed = true
                return SessionOutcome(plaintext, work, skipped, null)
            } finally {
                if (!committed) advance.close()
            }
        } catch (e: CryptoException.InvalidPublicKey) {
            work.close()
            skipped.forEach { it.seed.wipe() }
            throw ProtocolError.InvalidPublicKey(e)
        } catch (t: Throwable) {
            work.close()
            skipped.forEach { it.seed.wipe() }
            throw t
        }
    }

    private fun dhRatchet(work: SessionState, packet: WirePacket, skipped: MutableList<SkippedEntry>) {
        val oldRemote = work.dhRemote
        val oldChain = work.recvChain
        if (oldChain != null) {
            val oldKeyId = checkNotNull(oldRemote).copyBytes()
            val skip = oldChain.skipTo(packet.previousCounter, limits.maxSkippedMessagesPerChain, kdf)
            skip.skipped.forEach { skipped += SkippedEntry(oldKeyId, it.number, it.seed) }
            oldChain.close()
            work.recvChain = skip.chainAfter
        }

        work.previousSendChainLength = work.sendChain?.counter ?: 0L
        work.dhRemote = packet.ratchetKey

        val dh1 = suite.keyAgreement.agree(work.dhSelf.privateKey, packet.ratchetKey)
        val step1 = try {
            kdf.rootStep(work.rootKey, dh1)
        } finally {
            dh1.wipe()
        }
        work.rootKey.wipe()
        work.rootKey = step1.rootKey
        work.recvChain?.close()
        work.recvChain = RatchetChain(step1.chainKey, 0)

        val fresh = suite.keyAgreement.generateKeyPair()
        val dh2 = suite.keyAgreement.agree(fresh.privateKey, packet.ratchetKey)
        val step2 = try {
            kdf.rootStep(work.rootKey, dh2)
        } finally {
            dh2.wipe()
        }
        work.rootKey.wipe()
        work.rootKey = step2.rootKey
        work.dhSelf.close()
        work.dhSelf = fresh
        work.sendChain?.close()
        work.sendChain = RatchetChain(step2.chainKey, 0)
    }
}
