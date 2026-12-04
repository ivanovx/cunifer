package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.DomainContext
import dev.starken.e2ee.crypto.DomainPurposes
import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.jvm.JvmCryptoSuite
import dev.starken.e2ee.crypto.jvm.AeadKind
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PreKeyBundleValidatorTest {
    private val suite = JvmCryptoSuite.create(AeadKind.AES_256_GCM)
    private val factory = PreKeyFactory(suite)
    private val now = 1_800_000_000_000L

    // Боб е един потребител с ЕДНА идентичност и две устройства.
    private val bobIdentity = IdentityKeyPair.generate(suite)
    private val bobAddr = PeerAddress("bob", 2)
    private val bobPhone = PeerAddress("bob", 3)
    private val bobReg = 4242

    // Алиса също има идентичност, споделена между устройствата ѝ; това е устройство 1.
    private val aliceIdentity = IdentityKeyPair.generate(suite)
    private val aliceStore = InMemoryIdentityKeyStore(PeerAddress("alice", 1), aliceIdentity, 1)
    private val validator = PreKeyBundleValidator(suite, aliceStore)

    private fun bundleFor(
        identity: IdentityKeyPair,
        address: PeerAddress,
        reg: Int = bobReg,
        ts: Long = now,
        withOtp: Boolean = true,
    ): PreKeyBundle {
        val spk = factory.generateSignedPreKey(identity, address, reg, 7, ts)
        val otp = if (withOtp) factory.generateOneTimePreKeys(100, 1).single() else null
        return factory.buildBundle(address, reg, identity, spk, otp)
    }

    private fun bobBundle(ts: Long = now, withOtp: Boolean = true) = bundleFor(bobIdentity, bobAddr, ts = ts, withOtp = withOtp)

    private fun keysOf(b: PreKeyBundle) = IdentityPublicKeys(b.identitySigningKey, b.identityDhKey)

    /** Нов bundle със заменени полета и СЪЩИЯ подпис — за тест на tamper-detection. */
    private fun PreKeyBundle.with(
        suiteId: Int = this.suiteId,
        address: PeerAddress = this.address,
        registrationId: Int = this.registrationId,
        identitySigningKey: PublicKeyBytes = this.identitySigningKey,
        identityDhKey: PublicKeyBytes = this.identityDhKey,
        signedPreKeyId: Int = this.signedPreKeyId,
        signedPreKey: PublicKeyBytes = this.signedPreKey,
        timestamp: Long = this.signedPreKeyTimestampMillis,
        signature: ByteArray = this.signedPreKeySignature,
        oneTimePreKey: PublicKeyBytes? = this.oneTimePreKey,
    ) = PreKeyBundle(
        version, suiteId, address, registrationId, identitySigningKey, identityDhKey,
        signedPreKeyId, signedPreKey, timestamp, signature,
        if (oneTimePreKey == null) null else (oneTimePreKeyId ?: 0), oneTimePreKey,
    )

    private fun freshDh() = suite.keyAgreement.generateKeyPair().publicKey

    @Test
    fun validBundleIsAcceptedAsFirstUseThenTrusted() = runTest {
        val bundle = bobBundle()
        val decoded = PreKeyBundle.decode(bundle.encode()) // и през wire кодирането
        assertEquals(TrustDecision.FIRST_USE, validator.validate(bobAddr, decoded, now).trust)

        aliceStore.recordIdentity(bobAddr.userId, keysOf(bundle))
        assertEquals(TrustDecision.TRUSTED, validator.validate(bobAddr, decoded, now).trust)
    }

    // ---- multi-device: доверието е по потребител ----

    @Test
    fun secondDeviceOfTrustedUserIsTrustedWithoutNewTofu() = runTest {
        val first = bobBundle()
        assertEquals(TrustDecision.FIRST_USE, validator.validate(bobAddr, first, now).trust)
        aliceStore.recordIdentity(bobAddr.userId, keysOf(first))

        // друго устройство на Боб: собствени prekeys и registrationId, СЪЩАТА идентичност
        val phone = bundleFor(bobIdentity, bobPhone, reg = 9001)
        assertEquals(TrustDecision.TRUSTED, validator.validate(bobPhone, phone, now).trust)
        assertEquals(keysOf(first), aliceStore.getRemoteIdentity("bob"))
    }

    @Test
    fun deviceWithDifferentIdentityIsFlaggedEvenIfUserIsKnown() = runTest {
        aliceStore.recordIdentity("bob", keysOf(bobBundle()))
        val rogue = bundleFor(IdentityKeyPair.generate(suite), bobPhone, reg = 9001)
        assertFailsWith<ProtocolError.UntrustedIdentity> { validator.validate(bobPhone, rogue, now) }
    }

    @Test
    fun sameSigningKeyButDifferentDhKeyIsAChangedIdentity() = runTest {
        val b = bobBundle()
        aliceStore.recordIdentity("bob", keysOf(b))
        // валиден подпис от истинския подписващ ключ, но с друг DH идентичен ключ
        val evilDh = freshDh()
        val payload = PreKeyBundle.signedPayload(
            b.address, b.registrationId, b.identitySigningKey, evilDh,
            b.signedPreKeyId, b.signedPreKey, b.signedPreKeyTimestampMillis,
        )
        val sig = suite.signer.sign(bobIdentity.signing.privateKey, payload, PreKeyBundle.signingDomain(1, suite.suiteId))
        val forged = b.with(identityDhKey = evilDh, signature = sig)
        assertFailsWith<ProtocolError.UntrustedIdentity> { validator.validate(bobAddr, forged, now) }
    }

    @Test
    fun ownOtherDevicesAreTrustedAutomaticallyAndForeignKeysAreNot() = runTest {
        val mine = PeerAddress("alice", 2)
        val ownDevice = bundleFor(aliceIdentity, mine, reg = 55)
        assertEquals(TrustDecision.TRUSTED, validator.validate(mine, ownDevice, now).trust)

        val impostor = bundleFor(IdentityKeyPair.generate(suite), mine, reg = 55)
        assertFailsWith<ProtocolError.UntrustedIdentity> { validator.validate(mine, impostor, now) }
    }

    @Test
    fun ownAccountIdentityCannotBeOverwritten() = runTest {
        assertFailsWith<IllegalArgumentException> {
            aliceStore.recordIdentity("alice", IdentityKeyPair.generate(suite).publicKeys)
        }
    }

    // ---- останалата валидация ----

    @Test
    fun bundleWithoutOneTimePreKeyIsValid() = runTest {
        validator.validate(bobAddr, bobBundle(withOtp = false), now)
    }

    @Test
    fun everySignedFieldIsBoundBySignature() = runTest {
        val b = bobBundle()
        val tampered = listOf(
            b.with(registrationId = b.registrationId + 1),
            b.with(identityDhKey = freshDh()),
            b.with(signedPreKeyId = b.signedPreKeyId + 1),
            b.with(signedPreKey = freshDh()),
            b.with(timestamp = b.signedPreKeyTimestampMillis + 1),
            b.with(signature = b.signedPreKeySignature.also { it[0] = (it[0].toInt() xor 1).toByte() }),
        )
        for (t in tampered) {
            assertFailsWith<ProtocolError.InvalidSignature> { validator.validate(bobAddr, t, now) }
        }
    }

    @Test
    fun signatureIsBoundToTheDeviceAddress() = runTest {
        // подписът е за bob.2; същият bundle, представен като bob.3, не минава
        assertFailsWith<ProtocolError.InvalidSignature> {
            validator.validate(bobPhone, bobBundle().with(address = bobPhone), now)
        }
    }

    @Test
    fun swappedSigningKeyIsRejected() = runTest {
        val other = IdentityKeyPair.generate(suite)
        assertFailsWith<ProtocolError.InvalidSignature> {
            validator.validate(bobAddr, bobBundle().with(identitySigningKey = other.signing.publicKey), now)
        }
    }

    @Test
    fun signatureFromAnotherDomainIsRejected() = runTest {
        val b = bobBundle()
        val foreign = suite.signer.sign(
            bobIdentity.signing.privateKey,
            b.signedPayload(),
            DomainContext(1, DomainPurposes.PREKEY_BUNDLE, byteArrayOf(suite.suiteId.toByte())),
        )
        assertFailsWith<ProtocolError.InvalidSignature> { validator.validate(bobAddr, b.with(signature = foreign), now) }
    }

    @Test
    fun structuralChecks() = runTest {
        val b = bobBundle()
        assertFailsWith<ProtocolError.HandshakeFailed> { validator.validate(PeerAddress("bob", 99), b, now) }
        assertFailsWith<ProtocolError.HandshakeFailed> { validator.validate(bobAddr, b.with(suiteId = 2), now) }
    }

    @Test
    fun expiredAndFutureSignedPreKeys() = runTest {
        val policy = BundlePolicy(maxSignedPreKeyAgeMillis = 1_000, maxClockSkewMillis = 100)
        val v = PreKeyBundleValidator(suite, aliceStore, policy)
        v.validate(bobAddr, bobBundle(ts = now - 1_000), now)
        assertFailsWith<ProtocolError.KeyExpiredOrRotated> { v.validate(bobAddr, bobBundle(ts = now - 1_001), now) }
        v.validate(bobAddr, bobBundle(ts = now + 100), now)
        assertFailsWith<ProtocolError.HandshakeFailed> { v.validate(bobAddr, bobBundle(ts = now + 101), now) }
    }

    @Test
    fun lowOrderDhKeysAreRejected() = runTest {
        val zero = PublicKeyBytes(ByteArray(32))
        val b = bobBundle()
        assertFailsWith<ProtocolError.InvalidPublicKey> { validator.validate(bobAddr, b.with(signedPreKey = zero), now) }
        assertFailsWith<ProtocolError.InvalidPublicKey> { validator.validate(bobAddr, b.with(identityDhKey = zero), now) }
        assertFailsWith<ProtocolError.InvalidPublicKey> { validator.validate(bobAddr, b.with(oneTimePreKey = zero), now) }
    }

    @Test
    fun changedIdentityIsRejectedOrFlaggedByPolicyAndNothingIsStored() = runTest {
        val bundle = bobBundle()
        val impostor = IdentityKeyPair.generate(suite)
        aliceStore.recordIdentity("bob", impostor.publicKeys) // запазена е друга идентичност

        assertFailsWith<ProtocolError.UntrustedIdentity> { validator.validate(bobAddr, bundle, now) }

        val lenient = PreKeyBundleValidator(suite, aliceStore, BundlePolicy(identityChangePolicy = IdentityChangePolicy.ALLOW_WITH_FLAG))
        assertEquals(TrustDecision.UNTRUSTED_CHANGED_KEY, lenient.validate(bobAddr, bundle, now).trust)
        assertEquals(impostor.publicKeys, aliceStore.getRemoteIdentity("bob")) // не е презаписана
    }

    @Test
    fun failedValidationLeavesStoresUntouched() = runTest {
        val bundle = bobBundle()
        runCatching { validator.validate(bobAddr, bundle.with(registrationId = 1), now) }
        assertNull(aliceStore.getRemoteIdentity("bob"))
        assertEquals(TrustDecision.FIRST_USE, aliceStore.evaluateTrust("bob", keysOf(bundle)))
    }
}

class PreKeyStoreTest {
    private val suite = JvmCryptoSuite.create(AeadKind.AES_256_GCM)
    private val factory = PreKeyFactory(suite)

    @Test
    fun oneTimePreKeysAreConsumedExactlyOnce() = runTest {
        val store = InMemoryPreKeyStore()
        val keys = factory.generateOneTimePreKeys(10, 3)
        assertEquals(listOf(10, 11, 12), keys.map { it.id })
        store.storeOneTimePreKeys(keys)
        assertEquals(3, store.oneTimePreKeyCount())
        assertTrue(store.consumeOneTimePreKey(11))
        assertFalse(store.consumeOneTimePreKey(11))
        assertEquals(null, store.loadOneTimePreKey(11))
        assertEquals(2, store.oneTimePreKeyCount())
    }

    @Test
    fun signedPreKeyRoundTripThroughStore() = runTest {
        val identity = IdentityKeyPair.generate(suite)
        val spk = factory.generateSignedPreKey(identity, PeerAddress("a", 1), 1, 3, 1_000)
        val store = InMemoryPreKeyStore()
        store.storeSignedPreKey(spk)
        assertEquals(3, store.loadSignedPreKey(3)?.id)
        assertEquals(null, store.loadSignedPreKey(4))
    }

    @Test
    fun batchLimitsAreEnforced() {
        assertFailsWith<IllegalArgumentException> { factory.generateOneTimePreKeys(0, 0) }
        assertFailsWith<IllegalArgumentException> { factory.generateOneTimePreKeys(0, PreKeyFactory.MAX_BATCH + 1) }
        assertFailsWith<IllegalArgumentException> { factory.generateOneTimePreKeys(Int.MAX_VALUE, 2) }
    }
}
