package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.DomainContext
import dev.starken.e2ee.crypto.DomainPurposes
import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.jvm.JvmCryptoSuite
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class PreKeyBundleValidatorTest {
    private val suite = JvmCryptoSuite.create()
    private val factory = PreKeyFactory(suite)

    private val bobAddr = PeerAddress("bob", 2)
    private val bobIdentity = IdentityKeyPair.generate(suite)
    private val bobReg = 4242
    private val now = 1_800_000_000_000L

    private val aliceIdentity = IdentityKeyPair.generate(suite)
    private val aliceStore = InMemoryIdentityKeyStore(aliceIdentity, 1)
    private val validator = PreKeyBundleValidator(suite, aliceStore)

    private fun bobBundle(ts: Long = now, withOtp: Boolean = true): PreKeyBundle {
        val spk = factory.generateSignedPreKey(bobIdentity, bobAddr, bobReg, 7, ts)
        val otp = if (withOtp) factory.generateOneTimePreKeys(100, 1).single() else null
        return factory.buildBundle(bobAddr, bobReg, bobIdentity, spk, otp)
    }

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
        // и през wire кодирането
        val decoded = PreKeyBundle.decode(bundle.encode())
        assertEquals(TrustDecision.FIRST_USE, validator.validate(bobAddr, decoded, now).trust)

        aliceStore.recordIdentity(bobAddr, bundle.identitySigningKey)
        assertEquals(TrustDecision.TRUSTED, validator.validate(bobAddr, decoded, now).trust)
    }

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
    fun signatureIsBoundToAddress() = runTest {
        val other = PeerAddress("mallory", 2)
        // подписът е за bob.2; подаваме го като bundle на mallory.2 и очакваме mallory.2
        assertFailsWith<ProtocolError.InvalidSignature> { validator.validate(other, bobBundle().with(address = other), now) }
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
        assertFailsWith<ProtocolError.HandshakeFailed> { validator.validate(PeerAddress("bob", 3), b, now) }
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
        aliceStore.recordIdentity(bobAddr, impostor.signing.publicKey) // запазена е друга идентичност

        assertFailsWith<ProtocolError.UntrustedIdentity> { validator.validate(bobAddr, bundle, now) }

        val lenient = PreKeyBundleValidator(suite, aliceStore, BundlePolicy(identityChangePolicy = IdentityChangePolicy.ALLOW_WITH_FLAG))
        assertEquals(TrustDecision.UNTRUSTED_CHANGED_KEY, lenient.validate(bobAddr, bundle, now).trust)
        // валидацията не презаписва запазената идентичност
        assertEquals(impostor.signing.publicKey, aliceStore.getRemoteIdentity(bobAddr))
    }

    @Test
    fun failedValidationLeavesStoresUntouched() = runTest {
        val bundle = bobBundle()
        runCatching { validator.validate(bobAddr, bundle.with(registrationId = 1), now) }
        assertEquals(null, aliceStore.getRemoteIdentity(bobAddr))
        assertEquals(TrustDecision.FIRST_USE, aliceStore.evaluateTrust(bobAddr, bundle.identitySigningKey))
    }
}

class PreKeyStoreTest {
    private val suite = JvmCryptoSuite.create()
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
