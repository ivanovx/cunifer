package dev.starken.e2ee.protocol.storage

import dev.starken.e2ee.crypto.KeyPairBytes
import dev.starken.e2ee.crypto.MlKem768Encapsulation
import dev.starken.e2ee.crypto.MlKem768KeyPair
import dev.starken.e2ee.crypto.MlKem768PublicKey
import dev.starken.e2ee.crypto.PublicKeyBytes
import dev.starken.e2ee.crypto.SecretBytes
import dev.starken.e2ee.protocol.BinaryReader
import dev.starken.e2ee.protocol.BinaryWriter
import dev.starken.e2ee.protocol.DeviceInfo
import dev.starken.e2ee.protocol.IdentityKeyPair
import dev.starken.e2ee.protocol.IdentityPublicKeys
import dev.starken.e2ee.protocol.OneTimePreKeyRecord
import dev.starken.e2ee.protocol.OneTimeMlKemPreKeyRecord
import dev.starken.e2ee.protocol.PeerAddress
import dev.starken.e2ee.protocol.PendingPreKey
import dev.starken.e2ee.protocol.ProtocolError
import dev.starken.e2ee.protocol.RatchetChain
import dev.starken.e2ee.protocol.SessionRecord
import dev.starken.e2ee.protocol.SessionState
import dev.starken.e2ee.protocol.SignedPreKeyRecord
import dev.starken.e2ee.protocol.peerAddress
import kotlin.text.CharacterCodingException

/** Повредени или неразбираеми данни в сториджа: всяка грешка при декодиране е [ProtocolError.StorageError]. */
internal inline fun <T> decoding(block: () -> T): T =
    try {
        block()
    } catch (e: ProtocolError.StorageError) {
        throw e
    } catch (e: ProtocolError) {
        throw ProtocolError.StorageError(e)
    } catch (e: IllegalArgumentException) {
        throw ProtocolError.StorageError(e)
    }

/**
 * Версиониран двоичен формат на постоянното състояние (big-endian, същите примитиви като wire форматите).
 * Първият байт на всеки blob е версията; session record е v2, останалите записи са v1.
 * Непозната версия или остатъчни байтове => StorageError.
 * Буферите с тайни се зануляват след употреба.
 *
 * ```
 * SessionRecord  = ver u8 | state(current) | count u16 | state(previous) * count
 * state          = lp(sessionId) | address | remoteRegistrationId u32 | localIdentityDh[32] | remoteIdentityDh[32]
 *                  | opt(baseKey) | rootKey[32] | dhSelfPrivate[32] | dhSelfPublic[32] | opt(dhRemote)
 *                  | opt(chain) send | opt(chain) recv | previousSendChainLength u64 | opt(pending)
 * chain          = chainKey[32] | counter u64
 * pending        = ephemeral[32] | signedPreKeyId u32 | opt(oneTimePreKeyId u32) | signature[64] | registrationId u32
 *                  | opt(oneTimeMlKemPreKeyId u32 | mlKemCiphertext[1088]) (session v2)
 * SignedPreKey   = ver | id u32 | private[32] | public[32] | timestamp u64 | signature[64]
 * OneTimePreKey  = ver | id u32 | private[32] | public[32]
 * IdentityPair   = ver | signingPriv[32] | signingPub[32] | dhPriv[32] | dhPub[32]
 * LocalIdentity  = ver | address | registrationId u32 | IdentityPair-body
 * RemoteIdentity = ver | signingPub[32] | dhPub[32]
 * Devices        = ver | count u16 | (deviceId u32 | registrationId u32) * count
 * opt(x)         = 0 | 1 x
 * ```
 */
internal object StateCodec {
    private const val VERSION = 1
    private const val SESSION_VERSION = 2
    private const val KEY = PublicKeyBytes.SIZE
    private const val SIGNATURE = 64
    private const val ML_KEM_PRIVATE = MlKem768KeyPair.PRIVATE_KEY_SIZE
    private const val ML_KEM_PUBLIC = MlKem768PublicKey.PUBLIC_KEY_SIZE
    private const val MAX_PREVIOUS_SESSIONS = 64
    private const val MAX_SESSION_ID_BYTES = 64
    private const val MAX_DEVICES = 1024

    class LocalIdentity(val address: PeerAddress, val registrationId: Int, val identity: IdentityKeyPair)

    // ------------------------------------------------------------ SessionRecord

    fun encodeSessionRecord(record: SessionRecord): ByteArray {
        val w = BinaryWriter(1024)
        try {
            w.u8(SESSION_VERSION)
            writeState(w, record.current)
            w.u16(record.previous.size)
            record.previous.forEach { writeState(w, it) }
            return w.toByteArray()
        } finally {
            w.wipe()
        }
    }

    fun decodeSessionRecord(bytes: ByteArray): SessionRecord =
        decoding {
            val r = BinaryReader(bytes)
            val version = r.versionValue()
            if (version !in VERSION..SESSION_VERSION) throw ProtocolError.MalformedPacket()
            val acquired = ArrayList<SecretBytes>()
            try {
                val current = readState(r, acquired, version)
                val count = r.u16()
                if (count > MAX_PREVIOUS_SESSIONS) throw ProtocolError.MalformedPacket()
                val previous = ArrayList<SessionState>(count)
                repeat(count) { previous += readState(r, acquired, version) }
                r.requireFullyConsumed()
                SessionRecord(current, previous)
            } catch (t: Throwable) {
                acquired.forEach { it.wipe() }
                throw t
            }
        }

    private fun writeState(w: BinaryWriter, s: SessionState) {
        w.lengthPrefixed(s.sessionId.encodeToByteArray())
        w.peerAddress(s.remote)
        w.u32(s.remoteRegistrationId.toLong())
        w.bytes(s.localIdentityDhKey.copyBytes())
        w.bytes(s.remoteIdentityDhKey.copyBytes())
        w.optionalKey(s.baseKey)
        s.rootKey.withBytes { w.bytes(it) }
        s.dhSelf.privateKey.withBytes { w.bytes(it) }
        w.bytes(s.dhSelf.publicKey.copyBytes())
        w.optionalKey(s.dhRemote)
        w.chain(s.sendChain)
        w.chain(s.recvChain)
        w.u64(s.previousSendChainLength)
        w.pending(s.pending)
    }

    private fun readState(r: BinaryReader, acquired: MutableList<SecretBytes>, version: Int): SessionState {
        fun secret(): SecretBytes = SecretBytes.adopt(r.bytes(KEY)).also { acquired += it }
        val sessionId = r.sessionId()
        val remote = r.peerAddress()
        val remoteRegistrationId = r.nonNegativeInt()
        val localIdentityDh = PublicKeyBytes(r.bytes(KEY))
        val remoteIdentityDh = PublicKeyBytes(r.bytes(KEY))
        val baseKey = r.optionalKey()
        val rootKey = secret()
        val dhSelfPrivate = secret()
        val dhSelf = KeyPairBytes(dhSelfPrivate, PublicKeyBytes(r.bytes(KEY)))
        val dhRemote = r.optionalKey()
        val sendChain = r.chain(acquired)
        val recvChain = r.chain(acquired)
        val previousSendChainLength = r.u64()
        val pending = r.pending(version)
        return SessionState(
            sessionId, remote, remoteRegistrationId, localIdentityDh, remoteIdentityDh, baseKey,
            rootKey, dhSelf, dhRemote, sendChain, recvChain, previousSendChainLength, pending,
        )
    }

    // ------------------------------------------------------------ prekeys

    fun encodeSignedPreKey(record: SignedPreKeyRecord): ByteArray {
        val w = BinaryWriter(192)
        try {
            w.u8(VERSION)
            w.u32(record.id.toLong())
            record.keyPair.privateKey.withBytes { w.bytes(it) }
            w.bytes(record.keyPair.publicKey.copyBytes())
            w.u64(record.timestampMillis)
            w.bytes(record.signature)
            return w.toByteArray()
        } finally {
            w.wipe()
        }
    }

    fun decodeSignedPreKey(bytes: ByteArray): SignedPreKeyRecord =
        decoding {
            val r = BinaryReader(bytes)
            r.version()
            val id = r.nonNegativeInt()
            val priv = r.bytes(KEY)
            try {
                val pub = PublicKeyBytes(r.bytes(KEY))
                val timestamp = r.u64()
                val signature = r.bytes(SIGNATURE)
                r.requireFullyConsumed()
                SignedPreKeyRecord(id, KeyPairBytes(SecretBytes.adopt(priv), pub), timestamp, signature)
            } catch (t: Throwable) {
                priv.fill(0)
                throw t
            }
        }

    fun encodeOneTimePreKey(record: OneTimePreKeyRecord): ByteArray {
        val w = BinaryWriter(96)
        try {
            w.u8(VERSION)
            w.u32(record.id.toLong())
            record.keyPair.privateKey.withBytes { w.bytes(it) }
            w.bytes(record.keyPair.publicKey.copyBytes())
            return w.toByteArray()
        } finally {
            w.wipe()
        }
    }

    fun decodeOneTimePreKey(bytes: ByteArray): OneTimePreKeyRecord =
        decoding {
            val r = BinaryReader(bytes)
            r.version()
            val id = r.nonNegativeInt()
            val priv = r.bytes(KEY)
            try {
                val pub = PublicKeyBytes(r.bytes(KEY))
                r.requireFullyConsumed()
                OneTimePreKeyRecord(id, KeyPairBytes(SecretBytes.adopt(priv), pub))
            } catch (t: Throwable) {
                priv.fill(0)
                throw t
            }
        }

    fun encodeOneTimeMlKemPreKey(record: OneTimeMlKemPreKeyRecord): ByteArray {
        val w = BinaryWriter(1 + 4 + ML_KEM_PRIVATE + ML_KEM_PUBLIC)
        try {
            w.u8(VERSION)
            w.u32(record.id.toLong())
            record.keyPair.privateKey.withBytes { w.bytes(it) }
            w.bytes(record.keyPair.publicKey.copyBytes())
            return w.toByteArray()
        } finally {
            w.wipe()
        }
    }

    fun decodeOneTimeMlKemPreKey(bytes: ByteArray): OneTimeMlKemPreKeyRecord =
        decoding {
            val r = BinaryReader(bytes)
            r.version()
            val id = r.nonNegativeInt()
            val priv = r.bytes(ML_KEM_PRIVATE)
            try {
                val pub = MlKem768PublicKey(r.bytes(ML_KEM_PUBLIC))
                r.requireFullyConsumed()
                OneTimeMlKemPreKeyRecord(id, MlKem768KeyPair(pub, SecretBytes.adopt(priv)))
            } catch (t: Throwable) {
                priv.fill(0)
                throw t
            }
        }

    // ------------------------------------------------------------ identities

    fun encodeLocalIdentity(address: PeerAddress, registrationId: Int, identity: IdentityKeyPair): ByteArray {
        val w = BinaryWriter(256)
        try {
            w.u8(VERSION)
            w.peerAddress(address)
            w.u32(registrationId.toLong())
            writeIdentityPair(w, identity)
            return w.toByteArray()
        } finally {
            w.wipe()
        }
    }

    fun decodeLocalIdentity(bytes: ByteArray): LocalIdentity =
        decoding {
            val r = BinaryReader(bytes)
            r.version()
            val address = r.peerAddress()
            val registrationId = r.nonNegativeInt()
            val identity = readIdentityPair(r)
            try {
                r.requireFullyConsumed()
            } catch (t: Throwable) {
                identity.close()
                throw t
            }
            LocalIdentity(address, registrationId, identity)
        }

    fun encodeIdentityPair(identity: IdentityKeyPair): ByteArray {
        val w = BinaryWriter(160)
        try {
            w.u8(VERSION)
            writeIdentityPair(w, identity)
            return w.toByteArray()
        } finally {
            w.wipe()
        }
    }

    fun decodeIdentityPair(bytes: ByteArray): IdentityKeyPair =
        decoding {
            val r = BinaryReader(bytes)
            r.version()
            val identity = readIdentityPair(r)
            try {
                r.requireFullyConsumed()
            } catch (t: Throwable) {
                identity.close()
                throw t
            }
            identity
        }

    private fun writeIdentityPair(w: BinaryWriter, identity: IdentityKeyPair) {
        identity.signing.privateKey.withBytes { w.bytes(it) }
        w.bytes(identity.signing.publicKey.copyBytes())
        identity.dh.privateKey.withBytes { w.bytes(it) }
        w.bytes(identity.dh.publicKey.copyBytes())
    }

    private fun readIdentityPair(r: BinaryReader): IdentityKeyPair {
        val signingPrivate = r.bytes(KEY)
        var dhPrivate: ByteArray? = null
        try {
            val signingPublic = PublicKeyBytes(r.bytes(KEY))
            val dh = r.bytes(KEY).also { dhPrivate = it }
            val dhPublic = PublicKeyBytes(r.bytes(KEY))
            val pair = IdentityKeyPair(
                KeyPairBytes(SecretBytes.adopt(signingPrivate), signingPublic),
                KeyPairBytes(SecretBytes.adopt(dh), dhPublic),
            )
            dhPrivate = null
            return pair
        } catch (t: Throwable) {
            signingPrivate.fill(0)
            dhPrivate?.fill(0)
            throw t
        }
    }

    fun encodeRemoteIdentity(keys: IdentityPublicKeys): ByteArray {
        val w = BinaryWriter(80)
        w.u8(VERSION)
        w.bytes(keys.signingKey.copyBytes())
        w.bytes(keys.dhKey.copyBytes())
        return w.toByteArray()
    }

    fun decodeRemoteIdentity(bytes: ByteArray): IdentityPublicKeys =
        decoding {
            val r = BinaryReader(bytes)
            r.version()
            val keys = IdentityPublicKeys(PublicKeyBytes(r.bytes(KEY)), PublicKeyBytes(r.bytes(KEY)))
            r.requireFullyConsumed()
            keys
        }

    // ------------------------------------------------------------ devices

    fun encodeDevices(devices: List<DeviceInfo>): ByteArray {
        require(devices.size <= MAX_DEVICES) { "too many devices" }
        val w = BinaryWriter(16 + 8 * devices.size)
        w.u8(VERSION)
        w.u16(devices.size)
        devices.forEach {
            w.u32(it.deviceId.toLong())
            w.u32(it.registrationId.toLong())
        }
        return w.toByteArray()
    }

    fun decodeDevices(bytes: ByteArray): List<DeviceInfo> =
        decoding {
            val r = BinaryReader(bytes)
            r.version()
            val count = r.u16()
            if (count > MAX_DEVICES) throw ProtocolError.MalformedPacket()
            val devices = List(count) { DeviceInfo(r.nonNegativeInt(), r.nonNegativeInt()) }
            r.requireFullyConsumed()
            devices
        }

    // ------------------------------------------------------------ reader/writer helpers

    private fun BinaryReader.version() {
        if (versionValue() != VERSION) throw ProtocolError.MalformedPacket()
    }

    private fun BinaryReader.versionValue(): Int = u8()

    private fun BinaryReader.nonNegativeInt(): Int {
        val v = u32()
        if (v > Int.MAX_VALUE) throw ProtocolError.MalformedPacket()
        return v.toInt()
    }

    private fun BinaryReader.sessionId(): String {
        val raw = lengthPrefixed(MAX_SESSION_ID_BYTES)
        if (raw.isEmpty()) throw ProtocolError.MalformedPacket()
        return try {
            raw.decodeToString(throwOnInvalidSequence = true)
        } catch (e: CharacterCodingException) {
            throw ProtocolError.MalformedPacket(e)
        }
    }

    private fun BinaryWriter.optionalKey(key: PublicKeyBytes?) {
        if (key == null) {
            u8(0)
        } else {
            u8(1)
            bytes(key.copyBytes())
        }
    }

    private fun BinaryReader.optionalKey(): PublicKeyBytes? =
        when (u8()) {
            0 -> null
            1 -> PublicKeyBytes(bytes(KEY))
            else -> throw ProtocolError.MalformedPacket()
        }

    private fun BinaryWriter.chain(chain: RatchetChain?) {
        if (chain == null) {
            u8(0)
        } else {
            u8(1)
            chain.withKeyBytes { bytes(it) }
            u64(chain.counter)
        }
    }

    private fun BinaryReader.chain(acquired: MutableList<SecretBytes>): RatchetChain? =
        when (u8()) {
            0 -> null
            1 -> {
                val key = SecretBytes.adopt(bytes(KEY)).also { acquired += it }
                RatchetChain(key, u64())
            }
            else -> throw ProtocolError.MalformedPacket()
        }

    private fun BinaryWriter.pending(pending: PendingPreKey?) {
        if (pending == null) {
            u8(0)
            return
        }
        u8(1)
        bytes(pending.ephemeralKey.copyBytes())
        u32(pending.signedPreKeyId.toLong())
        val otp = pending.oneTimePreKeyId
        if (otp == null) {
            u8(0)
        } else {
            u8(1)
            u32(otp.toLong())
        }
        bytes(pending.signature)
        u32(pending.registrationId.toLong())
        val mlKemId = pending.oneTimeMlKemPreKeyId
        val mlKemCiphertext = pending.oneTimeMlKemCiphertext
        if (mlKemId == null || mlKemCiphertext == null) {
            u8(0)
        } else {
            u8(1)
            u32(mlKemId.toLong())
            bytes(mlKemCiphertext)
        }
    }

    private fun BinaryReader.pending(version: Int): PendingPreKey? =
        when (u8()) {
            0 -> null
            1 -> {
                val ephemeral = PublicKeyBytes(bytes(KEY))
                val signedPreKeyId = nonNegativeInt()
                val oneTime: Int? = when (u8()) {
                    0 -> null
                    1 -> nonNegativeInt()
                    else -> throw ProtocolError.MalformedPacket()
                }
                val signature = bytes(SIGNATURE)
                val registrationId = nonNegativeInt()
                val mlKemId: Int?
                val mlKemCiphertext: ByteArray?
                if (version >= SESSION_VERSION) {
                    when (u8()) {
                        0 -> {
                            mlKemId = null
                            mlKemCiphertext = null
                        }
                        1 -> {
                            mlKemId = nonNegativeInt()
                            mlKemCiphertext = bytes(MlKem768Encapsulation.CIPHERTEXT_SIZE)
                        }
                        else -> throw ProtocolError.MalformedPacket()
                    }
                } else {
                    mlKemId = null
                    mlKemCiphertext = null
                }
                PendingPreKey(ephemeral, signedPreKeyId, oneTime, signature, registrationId, mlKemId, mlKemCiphertext)
            }
            else -> throw ProtocolError.MalformedPacket()
        }
}
