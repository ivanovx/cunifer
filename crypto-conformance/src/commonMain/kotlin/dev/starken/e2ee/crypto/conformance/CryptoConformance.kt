package dev.starken.e2ee.crypto.conformance

import dev.starken.e2ee.crypto.AeadCipher
import dev.starken.e2ee.crypto.CryptoException
import dev.starken.e2ee.crypto.CryptoSuite
import dev.starken.e2ee.crypto.DomainContext
import dev.starken.e2ee.crypto.HmacSha256
import dev.starken.e2ee.crypto.KeyDerivationFunction
import dev.starken.e2ee.crypto.KeyAgreement
import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.SecretBytes
import dev.starken.e2ee.crypto.SecureRandomSource
import dev.starken.e2ee.crypto.SignatureVerifier
import dev.starken.e2ee.crypto.Signer
import dev.starken.e2ee.crypto.Sha512
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/**
 * Общи known-answer тестове за ВСЕКИ криптографски провайдър (JVM/JCA, Wasm/libsodium, бъдещ native).
 * Всички вектори са или от RFC (4231, 5869, 7748, 8032, 8439), или изчислени НЕЗАВИСИМО (Python `cryptography`/hashlib)
 * по алгоритмите от документацията — така два провайдъра, които минават, са взаимно съвместими бит по бит.
 */
public object CryptoConformance {
    private val domain = DomainContext(1, "sig/signed-prekey", byteArrayOf(1))
    private val message = "conformance message".encodeToByteArray()

    /** Фиксира каноничния encoding на домейна (платформено-независим). */
    public fun checkDomainEncoding() {
        assertEquals(
            "737461726b656e2d653265652f736967737461726b656e2d653265652f696e666f0100117369672f7369676e65642d7072656b6579" +
                "000000010100000013636f6e666f726d616e6365206d657373616765",
            domain.signingPayload(message).toHexString(),
        )
    }

    /** RFC 4231 тестове 1, 2 и 6 (ключ по-дълъг от блока). */
    public fun checkHmac(hmac: HmacSha256) {
        assertEquals(
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            hmac.mac(ByteArray(20) { 0x0b }, "Hi There".encodeToByteArray()).toHexString(),
        )
        assertEquals(
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            hmac.mac("Jefe".encodeToByteArray(), "what do ya want for nothing?".encodeToByteArray()).toHexString(),
        )
        assertEquals(
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            hmac.mac(
                ByteArray(131) { 0xaa.toByte() },
                "Test Using Larger Than Block-Size Key - Hash Key First".encodeToByteArray(),
            ).toHexString(),
        )
    }

    public fun checkSha512(sha: Sha512) {
        assertEquals(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            sha.digest("abc".encodeToByteArray()).toHexString(),
        )
    }

    /** RFC 7748 §6.1 + симетрия + отхвърляне на нискоредова точка. */
    public fun checkKeyAgreement(agreement: KeyAgreement) {
        val alicePrivate = SecretBytes.adopt("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a".hexToByteArray())
        val bobPublic = PublicKeyBytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f".hexToByteArray())
        assertEquals(
            "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
            agreement.agree(alicePrivate, bobPublic).copyBytes().toHexString(),
        )

        val a = agreement.generateKeyPair()
        val b = agreement.generateKeyPair()
        assertTrue(agreement.agree(a.privateKey, b.publicKey).constantTimeEquals(agreement.agree(b.privateKey, a.publicKey)))
        assertFailsWith<CryptoException.InvalidPublicKey> { agreement.agree(a.privateKey, PublicKeyBytes(ByteArray(32))) }
    }

    /** RFC 8032 тест 1 (seed/pub) върху НАШИЯ домейн-свързан payload: детерминиран подпис, еднакъв на всички платформи. */
    public fun checkSignatures(signer: Signer, verifier: SignatureVerifier) {
        val seed = SecretBytes.adopt("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60".hexToByteArray())
        val publicKey = PublicKeyBytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a".hexToByteArray())
        val golden = "7c57eac434addc74f7211d7e2675d2c5e650e66affdddf9ba717af95e2da5966c27e2a76057a2b1514cf366ace6d11a937a3e59663414888db06adbac1002f03"

        val signature = signer.sign(seed, message, domain)
        assertEquals(golden, signature.toHexString())
        assertTrue(verifier.verify(publicKey, message, signature, domain))
        assertFalse(verifier.verify(publicKey, message, signature, DomainContext(1, "sig/prekey-bundle", byteArrayOf(1))))
        assertFalse(verifier.verify(publicKey, "other".encodeToByteArray(), signature, domain))
        assertFalse(verifier.verify(publicKey, message, signature.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }, domain))
        assertFalse(verifier.verify(publicKey, message, signature.copyOf(63), domain))

        val pair = signer.generateKeyPair()
        assertTrue(verifier.verify(pair.publicKey, message, signer.sign(pair.privateKey, message, domain), domain))
    }

    /** HKDF през нашата DomainContext рамка (salt = domain.salt, info = encodeInfo), с и без сол, едно- и многоблоков изход. */
    public fun checkKdf(kdf: KeyDerivationFunction) {
        val ikm = SecretBytes.adopt(ByteArray(32) { 0x42 })
        assertEquals(
            "974dfcf7255e131a0607af183d06737bd18f17ed0dac24855f543e351361f9ee44dceb7d83a30b36bd0abf995f349e41820b98c355a7a76f880a297d8bc5baf9",
            kdf.derive(ikm, DomainContext(1, "ratchet/root", byteArrayOf(1, 2, 3), ByteArray(32) { 9 }), 64).copyBytes().toHexString(),
        )
        assertEquals(
            "cccdc06df52887440a67a6c0eabee9e0ca9b494d1601bce4b992581e4c4a23ce07d967cea3f942301f01a60037bdf0c7b47bcb55d0d25851f64b964b82144cd1" +
                "f286b237791b16d28dec941641f5a4504448cb6ae5628c447f4c68ab3278634de3933a25",
            kdf.derive(ikm, DomainContext(1, "x"), 100).copyBytes().toHexString(),
        )
    }

    /** RFC 8439 §2.8.2 — само за suite със ChaCha20-Poly1305 (suiteId = 2). */
    public fun checkChaCha20Poly1305(aead: AeadCipher) {
        val key = SecretBytes.adopt(ByteArray(32) { (0x80 + it).toByte() })
        val nonce = "070000004041424344454647".hexToByteArray()
        val aad = "50515253c0c1c2c3c4c5c6c7".hexToByteArray()
        val plaintext = ("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, " +
            "sunscreen would be it.").encodeToByteArray()
        val expected = "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3" +
            "692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
        assertEquals(expected, aead.encrypt(key, nonce, plaintext, aad).toHexString())
        assertContentEquals(plaintext, aead.decrypt(key, nonce, expected.hexToByteArray(), aad))
    }

    /** Поведение, общо за всеки AEAD: пълен цикъл, подправяне, друг AAD, прекалено къс вход. */
    public fun checkAeadBehavior(aead: AeadCipher) {
        val key = SecretBytes.adopt(ByteArray(32) { 7 })
        val nonce = ByteArray(12) { 3 }
        val aad = "header".encodeToByteArray()
        val ciphertext = aead.encrypt(key, nonce, "hello".encodeToByteArray(), aad)
        assertEquals(5 + AeadCipher.TAG_SIZE, ciphertext.size)
        assertContentEquals("hello".encodeToByteArray(), aead.decrypt(key, nonce, ciphertext, aad))

        assertFailsWith<CryptoException.AeadAuthenticationFailed> {
            aead.decrypt(key, nonce, ciphertext.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }, aad)
        }
        assertFailsWith<CryptoException.AeadAuthenticationFailed> { aead.decrypt(key, nonce, ciphertext, "other".encodeToByteArray()) }
        assertFailsWith<CryptoException.AeadAuthenticationFailed> { aead.decrypt(key, nonce, ByteArray(4), aad) }
    }

    public fun checkRandom(random: SecureRandomSource) {
        assertNotEquals(random.nextBytes(32).toHexString(), random.nextBytes(32).toHexString())
        val target = ByteArray(8)
        random.fillBytes(target, 2, 4)
        assertEquals(0, target[0].toInt())
        assertEquals(0, target[7].toInt())
        assertEquals(32, random.nextBytes(32).size)
    }

    /** Всичко, което важи за един пълен [CryptoSuite]. ChaCha вектора се вика отделно за suiteId = 2. */
    public fun checkSuite(suite: CryptoSuite) {
        checkDomainEncoding()
        checkSha512(suite.sha512)
        checkKeyAgreement(suite.keyAgreement)
        checkSignatures(suite.signer, suite.verifier)
        checkKdf(suite.kdf)
        checkAeadBehavior(suite.aead)
        checkRandom(suite.random)
    }
}
