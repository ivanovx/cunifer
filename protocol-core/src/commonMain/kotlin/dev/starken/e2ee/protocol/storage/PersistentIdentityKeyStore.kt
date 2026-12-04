package dev.starken.e2ee.protocol.storage

import dev.starken.e2ee.protocol.IdentityKeyPair
import dev.starken.e2ee.protocol.IdentityKeyStore
import dev.starken.e2ee.protocol.IdentityPublicKeys
import dev.starken.e2ee.protocol.PeerAddress
import dev.starken.e2ee.protocol.ProtocolError
import dev.starken.e2ee.protocol.TrustDecision

/**
 * Постоянен стор за идентичности. Локалната идентичност (адрес, registrationId, ключове) се създава при първото
 * [open] и после се чете; доверените отдалечени идентичности са по потребител.
 */
public class PersistentIdentityKeyStore private constructor(
    private val blobs: BlobStore,
    private val protector: AtRestProtector,
    private val localAddress: PeerAddress,
    private val identity: IdentityKeyPair,
    private val registrationId: Int,
) : IdentityKeyStore, AutoCloseable {
    override suspend fun getLocalAddress(): PeerAddress = localAddress

    override suspend fun getLocalIdentity(): IdentityKeyPair = identity

    override suspend fun getRegistrationId(): Int = registrationId

    override suspend fun evaluateTrust(userId: String, identity: IdentityPublicKeys): TrustDecision {
        val known = getRemoteIdentity(userId)
        return when {
            known == null -> TrustDecision.FIRST_USE
            known == identity -> TrustDecision.TRUSTED
            else -> TrustDecision.UNTRUSTED_CHANGED_KEY
        }
    }

    override suspend fun recordIdentity(userId: String, identity: IdentityPublicKeys) {
        require(userId != localAddress.userId) { "own account identity cannot be overwritten" }
        blobs.transaction { tx ->
            recordIdentity(tx, userId, identity)
        }
    }

    override suspend fun recordIdentityIfAccepted(
        userId: String,
        identity: IdentityPublicKeys,
        allowChangedIdentity: Boolean,
    ): TrustDecision {
        require(userId != localAddress.userId) { "own account identity cannot be overwritten" }
        return blobs.transaction { tx ->
            val decision = evaluateTrust(tx, userId, identity)
            if (decision == TrustDecision.UNTRUSTED_CHANGED_KEY && !allowChangedIdentity) {
                throw ProtocolError.UntrustedIdentity()
            }
            if (decision != TrustDecision.TRUSTED) recordIdentity(tx, userId, identity)
            decision
        }
    }

    override suspend fun getRemoteIdentity(userId: String): IdentityPublicKeys? {
        if (userId == localAddress.userId) return identity.publicKeys
        return blobs.transaction { tx ->
            val key = StoreKeys.user(userId)
            tx.get(Tables.REMOTE_IDENTITIES, key)?.let { sealed ->
                val plaintext = protector.openFrom(Tables.REMOTE_IDENTITIES, key, sealed)
                try {
                    StateCodec.decodeRemoteIdentity(plaintext)
                } finally {
                    plaintext.fill(0)
                }
            }
        }
    }

    internal fun belongsTo(store: BlobStore): Boolean = blobs === store

    internal fun evaluateTrust(
        tx: BlobTransaction,
        userId: String,
        remoteIdentity: IdentityPublicKeys,
    ): TrustDecision {
        val known = if (userId == localAddress.userId) {
            identity.publicKeys
        } else {
            val key = StoreKeys.user(userId)
            tx.get(Tables.REMOTE_IDENTITIES, key)?.let { sealed ->
                val plaintext = protector.openFrom(Tables.REMOTE_IDENTITIES, key, sealed)
                try {
                    StateCodec.decodeRemoteIdentity(plaintext)
                } finally {
                    plaintext.fill(0)
                }
            }
        }
        return when {
            known == null -> TrustDecision.FIRST_USE
            known == remoteIdentity -> TrustDecision.TRUSTED
            else -> TrustDecision.UNTRUSTED_CHANGED_KEY
        }
    }

    internal fun recordIdentity(tx: BlobTransaction, userId: String, remoteIdentity: IdentityPublicKeys) {
        require(userId != localAddress.userId) { "own account identity cannot be overwritten" }
        val key = StoreKeys.user(userId)
        tx.put(
            Tables.REMOTE_IDENTITIES,
            key,
            protector.sealTo(Tables.REMOTE_IDENTITIES, key, StateCodec.encodeRemoteIdentity(remoteIdentity)),
        )
    }

    override fun close(): Unit = identity.close()

    public companion object {
        private const val LOCAL_KEY = "local"

        /**
         * Отваря стора или го създава: при първо извикване записва [newIdentity] и [newRegistrationId]; после
         * връща записаните (аргументите се игнорират). Адресът трябва да съвпада със записания.
         * За ново свързано устройство подай `newIdentity = { provisioned.identity }`.
         */
        public suspend fun open(
            blobs: BlobStore,
            protector: AtRestProtector,
            localAddress: PeerAddress,
            newRegistrationId: Int,
            newIdentity: () -> IdentityKeyPair,
        ): PersistentIdentityKeyStore {
            require(newRegistrationId >= 0) { "registrationId must be non-negative" }
            val local = blobs.transaction { tx ->
                val sealed = tx.get(Tables.IDENTITY, LOCAL_KEY)
                if (sealed != null) {
                    val plaintext = protector.openFrom(Tables.IDENTITY, LOCAL_KEY, sealed)
                    try {
                        StateCodec.decodeLocalIdentity(plaintext)
                    } finally {
                        plaintext.fill(0)
                    }
                } else {
                    val created = StateCodec.LocalIdentity(localAddress, newRegistrationId, newIdentity())
                    val plaintext = StateCodec.encodeLocalIdentity(created.address, created.registrationId, created.identity)
                    tx.put(Tables.IDENTITY, LOCAL_KEY, protector.sealTo(Tables.IDENTITY, LOCAL_KEY, plaintext))
                    created
                }
            }
            if (local.address != localAddress) {
                local.identity.close()
                throw ProtocolError.StorageError()
            }
            return PersistentIdentityKeyStore(blobs, protector, localAddress, local.identity, local.registrationId)
        }
    }
}
