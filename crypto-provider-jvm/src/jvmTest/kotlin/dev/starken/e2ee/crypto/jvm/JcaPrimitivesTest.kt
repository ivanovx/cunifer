package dev.starken.e2ee.crypto.jvm

import dev.starken.e2ee.crypto.CryptoException
import dev.starken.e2ee.crypto.DomainContext
import dev.starken.e2ee.crypto.HkdfSha256
import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.SecretBytes
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class HkdfTest {
    private val hkdf = HkdfSha256(JcaHmacSha256())

    // RFC 5869, Appendix A.1 (SHA-256, basic test case). Векторът е въведен ръчно — сверете с RFC при съмнение.
    @Test
    fun rfc5869TestCase1() {
        val ikm = ByteArray(22) { 0x0b }
        val salt = "000102030405060708090a0b0c".hexToByteArray()
        val info = "f0f1f2f3f4f5f6f7f8f9".hexToByteArray()
        val okm = hkdf.expand(hkdf.extract(salt, ikm), info, 42)
        assertEquals(
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
            okm.toHexString(),
        )
    }

    @Test
    fun differentDomainsYieldDifferentKeys() {
        val ikm = SecretBytes.copyOf(ByteArray(32) { 1 })
        val a = hkdf.derive(ikm, DomainContext(1, "ratchet/root"), 32)
        val b = hkdf.derive(ikm, DomainContext(1, "ratchet/chain"), 32)
        assertFalse(a.constantTimeEquals(b))
    }

    @Test
    fun deriveSupportsMultiBlockOutput() {
        val out = hkdf.derive(SecretBytes.copyOf(ByteArray(32) { 2 }), DomainContext(1, "x"), 100)
        assertEquals(100, out.size)
    }
}

class KeyAgreementTest {
    private val x25519 = JcaX25519KeyAgreement()

    // RFC 7748 §6.1 (сверете с RFC при съмнение).
    @Test
    fun rfc7748Vector() {
        val alicePriv = SecretBytes.adopt("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a".hexToByteArray())
        val bobPub = PublicKeyBytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f".hexToByteArray())
        val shared = x25519.agree(alicePriv, bobPub)
        assertEquals("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", shared.copyBytes().toHexString())
    }

    @Test
    fun agreementIsSymmetric() {
        val a = x25519.generateKeyPair()
        val b = x25519.generateKeyPair()
        assertTrue(x25519.agree(a.privateKey, b.publicKey).constantTimeEquals(x25519.agree(b.privateKey, a.publicKey)))
    }

    @Test
    fun lowOrderPointIsRejected() {
        val a = x25519.generateKeyPair()
        assertFailsWith<CryptoException.InvalidPublicKey> {
            x25519.agree(a.privateKey, PublicKeyBytes(ByteArray(32)))
        }
    }
}

class SignatureTest {
    private val signer = JcaEd25519Signer()
    private val verifier = JcaEd25519Verifier()
    private val domain = DomainContext(1, "sig/signed-prekey")

    @Test
    fun signAndVerifyRoundTrip() {
        val kp = signer.generateKeyPair()
        val msg = "prekey".encodeToByteArray()
        assertTrue(verifier.verify(kp.publicKey, msg, signer.sign(kp.privateKey, msg, domain), domain))
    }

    @Test
    fun wrongDomainTamperedMessageAndBadLengthFail() {
        val kp = signer.generateKeyPair()
        val msg = "prekey".encodeToByteArray()
        val sig = signer.sign(kp.privateKey, msg, domain)
        assertFalse(verifier.verify(kp.publicKey, msg, sig, DomainContext(1, "sig/prekey-bundle")))
        assertFalse(verifier.verify(kp.publicKey, "other".encodeToByteArray(), sig, domain))
        assertFalse(verifier.verify(kp.publicKey, msg, sig.copyOf(10), domain))
    }
}

class AeadTest {
    private fun forEachKind(block: (AeadKind) -> Unit) = AeadKind.entries.forEach(block)

    @Test
    fun roundTripAndTamperDetection() = forEachKind { kind ->
        val aead = JcaAeadCipher(kind)
        val key = SecretBytes.copyOf(ByteArray(32) { 9 })
        val nonce = ByteArray(12) { 3 }
        val aad = "header".encodeToByteArray()
        val ct = aead.encrypt(key, nonce, "hello".encodeToByteArray(), aad)
        assertContentEquals("hello".encodeToByteArray(), aead.decrypt(key, nonce, ct, aad))

        val tampered = ct.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertFailsWith<CryptoException.AeadAuthenticationFailed> { aead.decrypt(key, nonce, tampered, aad) }
        assertFailsWith<CryptoException.AeadAuthenticationFailed> {
            aead.decrypt(key, nonce, ct, "other".encodeToByteArray())
        }
        assertFailsWith<CryptoException.AeadAuthenticationFailed> { aead.decrypt(key, nonce, ByteArray(4), aad) }
    }
}
