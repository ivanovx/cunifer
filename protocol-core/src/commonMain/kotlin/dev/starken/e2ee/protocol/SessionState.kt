package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.KeyPairBytes
import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.SecretBytes

/** X3DH данни на инициатора, докато не е получен първи отговор — до тогава всяко съобщение е [PreKeyMessage]. */
public class PendingPreKey(
    public val ephemeralKey: PublicKeyBytes,
    public val signedPreKeyId: Int,
    public val oneTimePreKeyId: Int?,
    signature: ByteArray,
    public val registrationId: Int,
) {
    private val signatureBytes: ByteArray = signature.copyOf()

    public val signature: ByteArray get() = signatureBytes.copyOf()
}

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

/**
 * Всички сесии към един peer: [current] (с нея се пише) и ограничен архив [previous] — нужен за закъснели
 * съобщения и за едновременно инициирани сесии (при дешифриране се пробват всички; успешната става current).
 */
public class SessionRecord(
    public val current: SessionState,
    previous: List<SessionState> = emptyList(),
) : AutoCloseable {
    private val previousList: List<SessionState> = previous.toList()

    public val previous: List<SessionState> get() = previousList

    public fun copy(): SessionRecord = SessionRecord(current.copy(), previousList.map { it.copy() })

    public fun hasBaseKey(key: PublicKeyBytes): Boolean =
        current.baseKey == key || previousList.any { it.baseKey == key }

    /** Нова текуща сесия; старата текуща влиза в архива (копия), излишните се зануляват. [newCurrent] се поема. */
    public fun withNewCurrent(newCurrent: SessionState, maxArchived: Int): SessionRecord {
        val archived = ArrayList<SessionState>()
        archived += current.copy()
        previousList.forEach { archived += it.copy() }
        while (archived.size > maxArchived) archived.removeAt(archived.size - 1).close()
        return SessionRecord(newCurrent, archived)
    }

    override fun close() {
        current.close()
        previousList.forEach { it.close() }
    }
}
