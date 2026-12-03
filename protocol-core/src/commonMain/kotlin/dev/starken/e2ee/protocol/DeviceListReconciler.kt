package dev.starken.e2ee.protocol

/**
 * Прилага нов списък с устройства: валидира го, изчислява разликата, изтрива сесиите към премахнатите и
 * пререгистрираните устройства и накрая запазва списъка.
 */
public class DeviceListReconciler(
    private val directory: DeviceDirectory,
    private val sessions: SessionIndex,
    private val maxDevices: Int = DEFAULT_MAX_DEVICES,
) {
    init {
        require(maxDevices >= 1)
    }

    public suspend fun reconcile(userId: String, fresh: List<DeviceInfo>): DeviceDiff {
        if (fresh.size > maxDevices) throw ProtocolError.InvalidDeviceList()
        if (fresh.map { it.deviceId }.toSet().size != fresh.size) throw ProtocolError.InvalidDeviceList()

        val diff = diffDevices(directory.getDevices(userId) ?: emptyList(), fresh)
        for (device in diff.removed) sessions.deleteSession(PeerAddress(userId, device.deviceId))
        for (device in diff.reregistered) sessions.deleteSession(PeerAddress(userId, device.deviceId))
        directory.setDevices(userId, fresh.sortedBy { it.deviceId })
        return diff
    }

    public companion object {
        public const val DEFAULT_MAX_DEVICES: Int = 32
    }
}
