package dev.starken.e2ee.protocol.storage

import dev.starken.e2ee.protocol.PeerAddress

internal object Tables {
    const val SESSIONS = "sessions"
    const val SESSION_INDEX = "session_index"
    const val SKIPPED = "skipped"
    const val SIGNED_PREKEYS = "signed_prekeys"
    const val ONE_TIME_PREKEYS = "onetime_prekeys"
    const val ONE_TIME_ML_KEM_PREKEYS = "onetime_mlkem_prekeys"
    const val PENDING_ONE_TIME_PREKEY_UPLOADS = "pending_onetime_prekey_uploads"
    const val PENDING_ONE_TIME_ML_KEM_UPLOADS = "pending_onetime_mlkem_uploads"
    const val OUTBOX = "protocol_outbox"
    const val INBOX = "protocol_inbox"
    const val IDENTITY = "identity"
    const val REMOTE_IDENTITIES = "remote_identities"
    const val DEVICES = "devices"
    const val META = "meta"
}

internal object StoreKeys {
    fun user(userId: String): String = userId.encodeToByteArray().toHexString()

    fun peer(peer: PeerAddress): String = "${user(peer.userId)}.${peer.deviceId}"

    fun delivery(address: PeerAddress, messageId: String): String =
        "${peer(address)}.${user(messageId)}"

    fun skipped(scope: String, keyId: ByteArray, counter: Long): String =
        "${skippedScopePrefix(scope)}${keyId.toHexString()}|$counter"

    fun skippedScopePrefix(scope: String): String = "${scope.encodeToByteArray().toHexString()}|"

    fun context(table: String, key: String): String = "$table|$key"
}

internal fun AtRestProtector.sealTo(table: String, key: String, plaintext: ByteArray): ByteArray =
    try {
        seal(plaintext, StoreKeys.context(table, key))
    } finally {
        plaintext.fill(0)
    }

internal fun AtRestProtector.openFrom(table: String, key: String, sealed: ByteArray): ByteArray =
    open(sealed, StoreKeys.context(table, key))
