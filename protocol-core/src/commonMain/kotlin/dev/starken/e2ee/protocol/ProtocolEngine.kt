package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.CryptoException
import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.KeyPairBytes
import dev.starken.e2ee.crypto.ProtocolVersion
import dev.starken.e2ee.crypto.SecretBytes
import dev.starken.e2ee.protocol.domain.handshake.X3dh
import dev.starken.e2ee.protocol.domain.handshake.PqXdh
import dev.starken.e2ee.protocol.domain.session.ConsumedKey
import dev.starken.e2ee.protocol.domain.session.SessionOutcome
import dev.starken.e2ee.protocol.domain.session.SessionRatchetService
import dev.starken.e2ee.protocol.domain.session.SkippedEntry

/**
 * Оркестрира X3DH + Double Ratchet върху стореве. Правила, които държат протокола безопасен:
 *
 *  - **Authenticate before commit:** всичко се смята върху копие; състоянието се записва едва след успешен AEAD.
 *    Грешен/подправен пакет не променя нищо — нито сесията, нито кеша, нито one-time prekey-ите.
 *  - **Persist before release:** при шифроване напредналото състояние се записва ПРЕДИ шифрованото съобщение да
 *    бъде върнато (срив може да изгуби номер, но никога не повтаря ключ).
 *  - **Ред на commit при дешифриране:** пропуснати ключове в кеша -> запис на сесията -> консумиране на one-time
 *    prekey -> запис на идентичността. Всяка стъпка е идемпотентна при повторно доставяне.
 *  - Операциите по един peer се сериализират от [SessionLockManager].
 *
 * Стореве за сесии и пропуснати ключове са отделни интерфейси, така че commit-ът между тях не е една
 * транзакция; редът по-горе гарантира, че при срив се губи най-много съобщение, а не сигурност.
 */
public class ProtocolEngine(
    private val suite: CryptoSuite,
    private val identities: IdentityKeyStore,
    private val preKeys: PreKeyStore,
    private val sessions: SessionStore,
    private val skippedKeys: SkippedKeyCache,
    private val nowMillis: () -> Long,
    private val locks: SessionLockManager = MutexSessionLockManager(),
    private val limits: ProtocolLimits = ProtocolLimits.DEFAULT,
    private val bundlePolicy: BundlePolicy = BundlePolicy(),
) {
    private val kdf = RatchetKdf(suite.kdf)
    private val ratchet = SessionRatchetService(suite, kdf, MessageCipher(suite, kdf), skippedKeys, limits)
    private val x3dh = X3dh(suite)
    private val pqXdh = PqXdh(suite, x3dh)
    private val validator = PreKeyBundleValidator(suite, identities, bundlePolicy)

    public suspend fun hasSession(peer: PeerAddress): Boolean = sessions.sessionRegistrationId(peer) != null

    /**
     * Инициаторска страна: валидира bundle-а (§6.2), прави X3DH и създава сесия. Първото съобщение към [peer]
     * ще бъде [PreKeyMessage]. Съществуваща сесия се архивира, не се губи.
     */
    public suspend fun establishSession(peer: PeerAddress, bundle: PreKeyBundle): EstablishedSession {
        val validated = validator.validate(peer, bundle, nowMillis())
        val local = identities.getLocalAddress()
        val identity = identities.getLocalIdentity()
        val registrationId = identities.getRegistrationId()
        return locks.withSessionLock(lockKey(peer), limits.lockTimeoutMillis) {
            val session = try {
                createInitiatorSession(local, peer, bundle, identity, registrationId)
            } catch (e: CryptoException.InvalidPublicKey) {
                throw ProtocolError.InvalidPublicKey(e)
            }
            val existing = sessions.load(peer)
            val record = existing?.withNewCurrent(session, limits.maxArchivedSessions) ?: SessionRecord(session)
            try {
                sessions.saveAtomic(peer, record)
            } finally {
                record.close()
                existing?.close()
            }
            if (validated.trust != TrustDecision.TRUSTED && peer.userId != local.userId) {
                identities.recordIdentity(peer.userId, IdentityPublicKeys(bundle.identitySigningKey, bundle.identityDhKey))
            }
            EstablishedSession(session.sessionId, validated.trust)
        }
    }

    /**
     * Изтрива всички сесии към [peer] (и пропуснатите им ключове). Следващото съобщение изисква нов [establishSession].
     * Ползва се при повредено състояние, смяна на идентичност или ръчен ресет. Не пипа доверието към идентичността.
     */
    public suspend fun resetSession(peer: PeerAddress) {
        locks.withSessionLock(lockKey(peer), limits.lockTimeoutMillis) {
            val record = try {
                sessions.load(peer)
            } catch (e: ProtocolError.StorageError) {
                null // повреден запис: пак го изтриваме
            }
            if (record != null) {
                try {
                    (listOf(record.current) + record.previous).forEach { skippedKeys.clearScope(it.sessionId) }
                } finally {
                    record.close()
                }
            }
            sessions.remove(peer)
        }
    }

    /**
     * Потребителят потвърди НОВАТА идентичност на [userId] (след [ProtocolError.UntrustedIdentity] или предупреждение
     * [TrustDecision.UNTRUSTED_CHANGED_KEY]): нулира сесиите към [devices] (старите са вързани към стария ключ) и чак
     * тогава записва новата идентичност. При срив по средата следващият опит отново пита потребителя — безопасно.
     */
    public suspend fun acceptIdentityChange(userId: String, identity: IdentityPublicKeys, devices: List<PeerAddress>) {
        require(devices.all { it.userId == userId }) { "all devices must belong to $userId" }
        devices.forEach { resetSession(it) }
        identities.recordIdentity(userId, identity)
    }

    public suspend fun encrypt(peer: PeerAddress, plaintext: ByteArray, appContext: ByteArray = ByteArray(0)): ByteArray {
        val local = identities.getLocalAddress()
        return locks.withSessionLock(lockKey(peer), limits.lockTimeoutMillis) {
            encryptLocked(local, peer, plaintext, appContext)
        }
    }

    /**
     * Приема обикновено съобщение или [PreKeyMessage]. [from] идва от транспорта; той е вързан в AAD, така че
     * подменен подател дава грешка на автентикацията. Връща plaintext или хвърля [ProtocolError].
     */
    public suspend fun decrypt(from: PeerAddress, packet: ByteArray, appContext: ByteArray = ByteArray(0)): ByteArray =
        when (val inbound = InboundPacket.decode(packet, limits)) {
            is InboundPacket.Message -> decryptMessage(from, inbound.packet, appContext)
            is InboundPacket.PreKey -> decryptPreKey(from, inbound.message, appContext)
        }

    // ---------------------------------------------------------------- encrypt

    private suspend fun encryptLocked(
        local: PeerAddress,
        peer: PeerAddress,
        plaintext: ByteArray,
        appContext: ByteArray,
    ): ByteArray {
        val record = sessions.load(peer) ?: throw ProtocolError.SessionNotFound()
        try {
            val work = record.current // record е наше частно копие — мутираме на място
            val context = PairwiseContext(local, peer, work.localIdentityDhKey, work.remoteIdentityDhKey)
            val packet = ratchet.encrypt(work, plaintext, context, appContext)
            val bytes = outgoing(local, work, packet)
            sessions.saveAtomic(peer, record) // persist-before-release
            return bytes
        } finally {
            record.close()
        }
    }

    private suspend fun outgoing(local: PeerAddress, work: SessionState, packet: WirePacket): ByteArray {
        val pending = work.pending ?: return packet.encode()
        val identity = identities.getLocalIdentity()
        return PreKeyMessage(
            if (pending.oneTimeMlKemPreKeyId == null) ProtocolVersion.V1 else ProtocolVersion.V2,
            suite.suiteId, local, pending.registrationId,
            identity.signing.publicKey, identity.dh.publicKey, pending.ephemeralKey,
            pending.signedPreKeyId, pending.oneTimePreKeyId, pending.signature, packet,
            pending.oneTimeMlKemPreKeyId, pending.oneTimeMlKemCiphertext,
        ).encode()
    }

    // ---------------------------------------------------------------- decrypt

    private suspend fun decryptMessage(from: PeerAddress, packet: WirePacket, appContext: ByteArray): ByteArray {
        if (packet.suiteId != suite.suiteId) throw ProtocolError.MalformedPacket()
        val local = identities.getLocalAddress()
        return locks.withSessionLock(lockKey(from), limits.lockTimeoutMillis) {
            val record = sessions.load(from) ?: throw ProtocolError.SessionNotFound()
            try {
                decryptAndCommit(local, from, record, packet, appContext)
            } finally {
                record.close()
            }
        }
    }

    private suspend fun decryptPreKey(from: PeerAddress, message: PreKeyMessage, appContext: ByteArray): ByteArray {
        if (message.suiteId != suite.suiteId) throw ProtocolError.MalformedPacket()
        if (message.sender != from) throw ProtocolError.HandshakeFailed()
        val local = identities.getLocalAddress()
        return locks.withSessionLock(lockKey(from), limits.lockTimeoutMillis) {
            val existing = sessions.load(from)
            try {
                if (existing != null && existing.hasBaseKey(message.ephemeralKey)) {
                    // повторно доставено първо съобщение на вече установена сесия: обикновен път, без нов X3DH
                    decryptAndCommit(local, from, existing, message.inner, appContext)
                } else {
                    val mlKemId = message.oneTimeMlKemPreKeyId
                    if (mlKemId == null) {
                        acceptNewSession(local, from, existing, message, appContext)
                    } else {
                        locks.withSessionLock("one-time-mlkem:$mlKemId", limits.lockTimeoutMillis) {
                            acceptNewSession(local, from, existing, message, appContext)
                        }
                    }
                }
            } finally {
                existing?.close()
            }
        }
    }

    /** Пробва текущата сесия, после архивираните; първата успешна се записва и става текуща. */
    private suspend fun decryptAndCommit(
        local: PeerAddress,
        from: PeerAddress,
        record: SessionRecord,
        packet: WirePacket,
        appContext: ByteArray,
    ): ByteArray {
        val candidates = listOf(record.current) + record.previous
        var firstError: ProtocolError? = null
        for ((index, candidate) in candidates.withIndex()) {
            val outcome = try {
                ratchet.decrypt(local, candidate, packet, appContext)
            } catch (e: ProtocolError) {
                if (firstError == null) firstError = e
                continue
            }
            try {
                commit(from, record, index, candidate.sessionId, outcome)
                return outcome.plaintext
            } finally {
                outcome.close()
            }
        }
        throw checkNotNull(firstError)
    }

    private suspend fun commit(
        peer: PeerAddress,
        record: SessionRecord,
        index: Int,
        sessionId: String,
        outcome: SessionOutcome,
    ) {
        val puts = outcome.skipped.map { SkippedKeyPut(sessionId, it.keyId, it.number, it.seed) }
        val removes = listOfNotNull(outcome.consumed?.let { SkippedKeyRef(it.scope, it.keyId, it.counter) })
        val next = nextRecord(record, index, outcome.newState)
        try {
            applyState(peer, next, puts, removes)
        } finally {
            next?.close()
        }
    }

    /**
     * Записва промените по сесията. С [TransactionalSessionStore] всичко е една транзакция; иначе се пише
     * поетапно в безопасен ред: добавяне на пропуснати ключове -> изтриване на консумиран -> запис на сесията.
     */
    private suspend fun applyState(
        peer: PeerAddress,
        record: SessionRecord?,
        puts: List<SkippedKeyPut>,
        removes: List<SkippedKeyRef>,
    ) {
        val transactional = sessions as? TransactionalSessionStore
        if (transactional != null) {
            transactional.commit(peer, record, puts, removes)
            return
        }
        for (p in puts) skippedKeys.putBounded(p.scopeId, p.keyId, p.counter, p.messageKey)
        for (r in removes) skippedKeys.remove(r.scopeId, r.keyId, r.counter)
        if (record != null) sessions.saveAtomic(peer, record)
    }

    private fun nextRecord(record: SessionRecord, index: Int, newState: SessionState?): SessionRecord? {
        if (index == 0) {
            return if (newState == null) null else SessionRecord(newState.copy(), record.previous.map { it.copy() })
        }
        // успешна е архивирана сесия: тя се повишава до текуща, старата текуща отива в архива
        val promoted = newState?.copy() ?: record.previous[index - 1].copy()
        val archived = ArrayList<SessionState>()
        archived += record.current.copy()
        record.previous.forEachIndexed { i, s -> if (i != index - 1) archived += s.copy() }
        while (archived.size > limits.maxArchivedSessions) archived.removeAt(archived.size - 1).close()
        return SessionRecord(promoted, archived)
    }

    // ---------------------------------------------------------------- X3DH responder

    private suspend fun acceptNewSession(
        local: PeerAddress,
        from: PeerAddress,
        existing: SessionRecord?,
        message: PreKeyMessage,
        appContext: ByteArray,
    ): ByteArray {
        // 1) подпис на инициатора, вързан към НАШЕТО устройство
        val payload = PreKeyMessage.signedPayload(
            message.sender, local, message.registrationId, message.identitySigningKey, message.identityDhKey,
            message.ephemeralKey, message.signedPreKeyId, message.oneTimePreKeyId,
            message.oneTimeMlKemPreKeyId, message.oneTimeMlKemCiphertext,
        )
        val signatureValid = try {
            suite.verifier.verify(
                message.identitySigningKey, payload, message.signature,
                PreKeyMessage.signingDomain(message.version, message.suiteId),
            )
        } catch (e: CryptoException.InvalidPublicKey) {
            throw ProtocolError.InvalidPublicKey(e)
        }
        if (!signatureValid) throw ProtocolError.InvalidSignature()

        // 2) доверие (по потребител); нищо не се записва преди успех
        val remoteKeys = IdentityPublicKeys(message.identitySigningKey, message.identityDhKey)
        val trust = identities.evaluateTrust(from.userId, remoteKeys)
        if (trust == TrustDecision.UNTRUSTED_CHANGED_KEY && bundlePolicy.identityChangePolicy == IdentityChangePolicy.REJECT) {
            throw ProtocolError.UntrustedIdentity()
        }

        // 3) нашите prekeys (само четене; консумиране след успех)
        val signedPreKey = preKeys.loadSignedPreKey(message.signedPreKeyId) ?: throw ProtocolError.KeyExpiredOrRotated()
        val oneTimeId = message.oneTimePreKeyId
        val oneTimePreKey = if (oneTimeId == null) null else preKeys.loadOneTimePreKey(oneTimeId) ?: throw ProtocolError.HandshakeFailed()
        val oneTimeMlKemId = message.oneTimeMlKemPreKeyId
        val oneTimeMlKemPreKey = if (oneTimeMlKemId == null) null
        else preKeys.loadOneTimeMlKemPreKey(oneTimeMlKemId) ?: throw ProtocolError.HandshakeFailed()

        // 4) X3DH + първоначално състояние на отговарящата страна
        val identity = identities.getLocalIdentity()
        // prekey записите са независими копия: затваряме ги веднага щом X3DH е готов
        val initial = try {
            val classicalSecret = try {
                x3dh.respond(identity, signedPreKey, oneTimePreKey, message.identityDhKey, message.ephemeralKey)
            } catch (e: CryptoException.InvalidPublicKey) {
                throw ProtocolError.InvalidPublicKey(e)
            }
            val secret = if (oneTimeMlKemPreKey == null || oneTimeMlKemId == null) {
                classicalSecret
            } else {
                try {
                    pqXdh.respond(
                        classicalSecret,
                        checkNotNull(message.oneTimeMlKemCiphertext),
                        oneTimeMlKemPreKey.keyPair.privateKey,
                        message.sender,
                        local,
                        message.registrationId,
                        identities.getRegistrationId(),
                        message.identitySigningKey,
                        message.identityDhKey,
                        identity.dh.publicKey,
                        message.ephemeralKey,
                        message.signedPreKeyId,
                        signedPreKey.keyPair.publicKey,
                        oneTimeId,
                        oneTimeMlKemId,
                        oneTimeMlKemPreKey.keyPair.publicKey,
                    )
                } finally {
                    classicalSecret.wipe()
                }
            }
            SessionState(
                sessionId = newSessionId(),
                remote = from,
                remoteRegistrationId = message.registrationId,
                localIdentityDhKey = identity.dh.publicKey,
                remoteIdentityDhKey = message.identityDhKey,
                baseKey = message.ephemeralKey,
                rootKey = secret,
                dhSelf = KeyPairBytes(signedPreKey.keyPair.privateKey.copy(), signedPreKey.keyPair.publicKey),
                dhRemote = null,
                sendChain = null,
                recvChain = null,
                previousSendChainLength = 0L,
                pending = null,
            )
        } finally {
            signedPreKey.close()
            oneTimePreKey?.close()
            oneTimeMlKemPreKey?.close()
        }

        // 5) дешифриране на вътрешното съобщение; при грешка нищо не е променено и one-time prekey-ят остава
        val outcome = try {
            ratchet.decrypt(local, initial, message.inner, appContext)
        } finally {
            initial.close()
        }
        try {
            val state = checkNotNull(outcome.newState)
            val puts = outcome.skipped.map { SkippedKeyPut(state.sessionId, it.keyId, it.number, it.seed) }
            val record = existing?.withNewCurrent(state.copy(), limits.maxArchivedSessions) ?: SessionRecord(state.copy())
            try {
                applyState(from, record, puts, emptyList())
            } finally {
                record.close()
            }
            if (!preKeys.consumeOneTimePreKeys(oneTimeId, oneTimeMlKemId)) {
                throw ProtocolError.HandshakeFailed()
            }
            if (trust != TrustDecision.TRUSTED && from.userId != local.userId) identities.recordIdentity(from.userId, remoteKeys)
            return outcome.plaintext
        } finally {
            outcome.close()
        }
    }

    // ---------------------------------------------------------------- X3DH initiator

    private fun createInitiatorSession(
        local: PeerAddress,
        peer: PeerAddress,
        bundle: PreKeyBundle,
        identity: IdentityKeyPair,
        registrationId: Int,
    ): SessionState {
        val initiationSecret: SecretBytes
        val ephemeral: KeyPairBytes
        val mlKemCiphertext: ByteArray?
        if (bundle.version == ProtocolVersion.V2) {
            val initiation = pqXdh.initiate(identity, bundle, local, registrationId)
            initiationSecret = initiation.secret
            ephemeral = initiation.ephemeral
            mlKemCiphertext = initiation.mlKemCiphertext
        } else {
            val initiation = x3dh.initiate(identity, bundle)
            initiationSecret = initiation.secret
            ephemeral = initiation.ephemeral
            mlKemCiphertext = null
        }
        val ephemeralPublic = ephemeral.publicKey
        ephemeral.close()
        val ratchet = try {
            suite.keyAgreement.generateKeyPair()
        } catch (t: Throwable) {
            initiationSecret.wipe()
            throw t
        }
        val step = try {
            val dh = suite.keyAgreement.agree(ratchet.privateKey, bundle.signedPreKey)
            try {
                kdf.rootStep(initiationSecret, dh)
            } finally {
                dh.wipe()
            }
        } catch (t: Throwable) {
            ratchet.close()
            throw t
        } finally {
            initiationSecret.wipe()
        }
        val payload = PreKeyMessage.signedPayload(
            local, peer, registrationId, identity.signing.publicKey, identity.dh.publicKey,
            ephemeralPublic, bundle.signedPreKeyId, bundle.oneTimePreKeyId,
            bundle.oneTimeMlKemPreKeyId, mlKemCiphertext,
        )
        val signature = suite.signer.sign(
            identity.signing.privateKey, payload, PreKeyMessage.signingDomain(bundle.version, suite.suiteId),
        )
        return SessionState(
            sessionId = newSessionId(),
            remote = peer,
            remoteRegistrationId = bundle.registrationId,
            localIdentityDhKey = identity.dh.publicKey,
            remoteIdentityDhKey = bundle.identityDhKey,
            baseKey = ephemeralPublic,
            rootKey = step.rootKey,
            dhSelf = ratchet,
            dhRemote = bundle.signedPreKey,
            sendChain = RatchetChain(step.chainKey, 0),
            recvChain = null,
            previousSendChainLength = 0L,
            pending = PendingPreKey(
                ephemeralPublic, bundle.signedPreKeyId, bundle.oneTimePreKeyId, signature, registrationId,
                bundle.oneTimeMlKemPreKeyId, mlKemCiphertext,
            ),
        )
    }

    private fun newSessionId(): String = suite.random.nextBytes(16).toHexString()

    private fun lockKey(peer: PeerAddress): String = "session:$peer"
}
