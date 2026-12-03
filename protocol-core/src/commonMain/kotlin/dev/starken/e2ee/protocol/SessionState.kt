package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.KeyPairBytes
import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.SecretBytes

/**
 * Състояние на Double Ratchet за една сесия (spec: RK, DHs, DHr, CKs, CKr, PN; Ns/Nr са броячите на веригите).
 * Мутира се САМО върху копие ([copy]) и се записва след успешна автентикация — виж [ProtocolEngine].
 */
public class SessionState(
    public val sessionId: String,
    public val remote: PeerAddress,
    /** registrationId на отдалеченото устройство към момента на handshake (за откриване на пререгистрация). */
    public val remoteRegistrationId: Int,
    public val localIdentityDhKey: PublicKeyBytes,
    public val remoteIdentityDhKey: PublicKeyBytes,
    /** X3DH ефемерният ключ на инициатора — разпознава повторно доставено първо съобщение. */
    public val baseKey: PublicKeyBytes?,
    rootKey: SecretBytes,
    dhSelf: KeyPairBytes,
    dhRemote: PublicKeyBytes?,
    sendChain: RatchetChain?,
    recvChain: RatchetChain?,
    previousSendChainLength: Long,
    pending: PendingPreKey?,
) : AutoCloseable {
    public var rootKey: SecretBytes = rootKey
        internal set

    public var dhSelf: KeyPairBytes = dhSelf
        internal set

    public var dhRemote: PublicKeyBytes? = dhRemote
        internal set

    public var sendChain: RatchetChain? = sendChain
        internal set

    public var recvChain: RatchetChain? = recvChain
        internal set

    /** PN: дължина на предишната изпращаща верига (отива в header-а). */
    public var previousSendChainLength: Long = previousSendChainLength
        internal set

    public var pending: PendingPreKey? = pending
        internal set

    /** Дълбоко копие (всички тайни се копират). */
    public fun copy(): SessionState =
        SessionState(
            sessionId, remote, remoteRegistrationId, localIdentityDhKey, remoteIdentityDhKey, baseKey,
            rootKey.copy(),
            KeyPairBytes(dhSelf.privateKey.copy(), dhSelf.publicKey),
            dhRemote,
            sendChain?.copy(),
            recvChain?.copy(),
            previousSendChainLength,
            pending,
        )

    override fun close() {
        rootKey.wipe()
        dhSelf.close()
        sendChain?.close()
        recvChain?.close()
    }
}
