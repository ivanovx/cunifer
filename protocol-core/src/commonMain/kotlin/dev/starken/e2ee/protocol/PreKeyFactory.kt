package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.ProtocolVersion

/** Генерира и подписва prekeys и сглобява публичния [PreKeyBundle] (spec §6.1). */
public class PreKeyFactory(private val suite: CryptoSuite) {
    public fun generateSignedPreKey(
        identity: IdentityKeyPair,
        address: PeerAddress,
        registrationId: Int,
        id: Int,
        timestampMillis: Long,
    ): SignedPreKeyRecord {
        val keyPair = suite.keyAgreement.generateKeyPair()
        val payload = PreKeyBundle.signedPayload(
            address, registrationId, identity.signing.publicKey, identity.dh.publicKey,
            id, keyPair.publicKey, timestampMillis,
        )
        val signature = suite.signer.sign(
            identity.signing.privateKey,
            payload,
            PreKeyBundle.signingDomain(ProtocolVersion.V1, suite.suiteId),
        )
        return SignedPreKeyRecord(id, keyPair, timestampMillis, signature)
    }

    public fun generateOneTimePreKeys(startId: Int, count: Int): List<OneTimePreKeyRecord> {
        require(startId >= 0 && count in 1..MAX_BATCH && startId.toLong() + count <= Int.MAX_VALUE) { "invalid batch" }
        return List(count) { OneTimePreKeyRecord(startId + it, suite.keyAgreement.generateKeyPair()) }
    }

    public fun generateOneTimeMlKemPreKeys(startId: Int, count: Int): List<OneTimeMlKemPreKeyRecord> {
        require(startId >= 0 && count in 1..MAX_BATCH && startId.toLong() + count <= Int.MAX_VALUE) { "invalid batch" }
        val mlKem = suite.mlKem768 ?: throw ProtocolError.PostQuantumUnavailable()
        return List(count) { OneTimeMlKemPreKeyRecord(startId + it, mlKem.generateKeyPair()) }
    }

    public fun signOneTimeMlKemPreKey(
        identity: IdentityKeyPair,
        address: PeerAddress,
        registrationId: Int,
        record: OneTimeMlKemPreKeyRecord,
    ): OneTimeMlKemPreKeyUpload {
        val payload = PreKeyBundle.oneTimeMlKemSignedPayload(
            address, registrationId, identity.signing.publicKey, identity.dh.publicKey,
            record.id, record.keyPair.publicKey,
        )
        val signature = suite.signer.sign(
            identity.signing.privateKey, payload, PreKeyBundle.oneTimeMlKemSigningDomain(suite.suiteId),
        )
        return OneTimeMlKemPreKeyUpload(record.id, record.keyPair.publicKey, signature)
    }

    public fun buildBundle(
        address: PeerAddress,
        registrationId: Int,
        identity: IdentityKeyPair,
        signedPreKey: SignedPreKeyRecord,
        oneTimePreKey: OneTimePreKeyRecord? = null,
        oneTimeMlKemPreKey: OneTimeMlKemPreKeyUpload? = null,
    ): PreKeyBundle =
        PreKeyBundle(
            version = if (oneTimeMlKemPreKey == null) ProtocolVersion.V1 else ProtocolVersion.V2,
            suiteId = suite.suiteId,
            address = address,
            registrationId = registrationId,
            identitySigningKey = identity.signing.publicKey,
            identityDhKey = identity.dh.publicKey,
            signedPreKeyId = signedPreKey.id,
            signedPreKey = signedPreKey.keyPair.publicKey,
            signedPreKeyTimestampMillis = signedPreKey.timestampMillis,
            signedPreKeySignature = signedPreKey.signature,
            oneTimePreKeyId = oneTimePreKey?.id,
            oneTimePreKey = oneTimePreKey?.keyPair?.publicKey,
            oneTimeMlKemPreKeyId = oneTimeMlKemPreKey?.id,
            oneTimeMlKemPreKey = oneTimeMlKemPreKey?.publicKey,
            oneTimeMlKemPreKeySignature = oneTimeMlKemPreKey?.signature,
        )

    public companion object {
        public const val MAX_BATCH: Int = 1_000
    }
}
