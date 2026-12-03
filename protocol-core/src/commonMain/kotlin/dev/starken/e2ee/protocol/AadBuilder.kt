package dev.starken.e2ee.protocol

/**
 * Каноничен AAD (spec §6.3). Налага се на ВСЕКИ AEAD encrypt/decrypt; всяка промяна в header, адреси,
 * идентичности, suite, версия или app context чупи тага преди да се върне plaintext.
 *
 * ```
 * "starken-e2ee/aad"                 16 bytes (фиксиран)
 * version u8 | suiteId u8 | scope u8 (1 = pairwise, 2 = group)
 * pairwise: address(sender) address(recipient) senderIK[32] recipientIK[32]
 * group:    lp(groupId utf8) address(sender) epoch u64
 * lp(header) lp(appContext)
 *
 * address = lp(userId utf8) deviceId u32        lp = u32 length || bytes
 * ```
 * Всяко поле с променлива дължина има length prefix => кодирането е инективно (няма двусмислени граници).
 */
public object AadBuilder {
    public const val MAX_APP_CONTEXT_BYTES: Int = 1 shl 16

    private const val SCOPE_PAIRWISE = 1
    private const val SCOPE_GROUP = 2
    private val MAGIC: ByteArray = "starken-e2ee/aad".encodeToByteArray()

    public fun pairwise(
        packet: WirePacket,
        context: PairwiseContext,
        appContext: ByteArray = ByteArray(0),
    ): ByteArray = pairwise(packet.version, packet.suiteId, packet.headerBytes(), context, appContext)

    public fun pairwise(
        version: Int,
        suiteId: Int,
        header: ByteArray,
        context: PairwiseContext,
        appContext: ByteArray,
    ): ByteArray {
        val w = prefix(version, suiteId, SCOPE_PAIRWISE)
        address(w, context.sender)
        address(w, context.recipient)
        w.bytes(context.senderIdentityKey.copyBytes())
        w.bytes(context.recipientIdentityKey.copyBytes())
        return finish(w, header, appContext)
    }

    public fun group(
        version: Int,
        suiteId: Int,
        header: ByteArray,
        groupId: GroupId,
        sender: PeerAddress,
        epoch: Long,
        appContext: ByteArray = ByteArray(0),
    ): ByteArray {
        val w = prefix(version, suiteId, SCOPE_GROUP)
        w.lengthPrefixed(groupId.value.encodeToByteArray())
        address(w, sender)
        w.u64(epoch)
        return finish(w, header, appContext)
    }

    private fun prefix(version: Int, suiteId: Int, scope: Int): BinaryWriter {
        val w = BinaryWriter()
        w.bytes(MAGIC)
        w.u8(version)
        w.u8(suiteId)
        w.u8(scope)
        return w
    }

    private fun address(w: BinaryWriter, address: PeerAddress) = w.peerAddress(address)

    private fun finish(w: BinaryWriter, header: ByteArray, appContext: ByteArray): ByteArray {
        require(appContext.size <= MAX_APP_CONTEXT_BYTES) { "appContext too large" }
        w.lengthPrefixed(header)
        w.lengthPrefixed(appContext)
        return w.toByteArray()
    }
}
