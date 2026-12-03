package dev.starken.e2ee.backend

/** Само метаданни от пакета, които сървърът така или иначе вижда; никакво съдържание. */
public class PacketInfo internal constructor(
    public val kind: PacketKind,
    public val version: Int,
    public val suiteId: Int,
    public val sizeBytes: Int,
    /** Само за [PacketKind.PREKEY_MESSAGE]. */
    public val senderUserId: String?,
    public val senderDeviceId: Int?,
)
