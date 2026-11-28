package dev.starken.e2ee.protocol

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Устройство в списъка на потребител. [registrationId] се сменя при пререгистрация на същия [deviceId];
 * така се познава, че старата сесия към устройството е невалидна.
 */
public data class DeviceInfo(public val deviceId: Int, public val registrationId: Int) {
    init {
        require(deviceId >= 0) { "deviceId must be non-negative" }
        require(registrationId >= 0) { "registrationId must be non-negative" }
    }
}

/** Кеш на авторитетния списък с устройства (обикновено идва от сървъра) — по потребител. */
public interface DeviceDirectory {
    /** `null` = списъкът за този потребител никога не е получаван (различно от празен списък). */
    public suspend fun getDevices(userId: String): List<DeviceInfo>?

    public suspend fun setDevices(userId: String, devices: List<DeviceInfo>)
}

public class InMemoryDeviceDirectory : DeviceDirectory {
    private val mutex = Mutex()
    private val lists = HashMap<String, List<DeviceInfo>>()

    override suspend fun getDevices(userId: String): List<DeviceInfo>? = mutex.withLock { lists[userId] }

    override suspend fun setDevices(userId: String, devices: List<DeviceInfo>) {
        mutex.withLock { lists[userId] = devices.toList() }
    }
}

/**
 * Минималният изглед към сесиите, нужен за fan-out и reconcile. Бъдещият `SessionStore` го имплементира.
 * [sessionRegistrationId] е registrationId на отдалеченото устройство към момента на handshake (или `null`).
 */
public interface SessionIndex {
    public suspend fun sessionRegistrationId(peer: PeerAddress): Int?

    public suspend fun deleteSession(peer: PeerAddress)
}

public class DeviceDiff(
    public val added: List<DeviceInfo>,
    public val removed: List<DeviceInfo>,
    /** Същият deviceId, нов registrationId (стойността е НОВАТА информация). */
    public val reregistered: List<DeviceInfo>,
) {
    public val isEmpty: Boolean get() = added.isEmpty() && removed.isEmpty() && reregistered.isEmpty()
}

public fun diffDevices(old: List<DeviceInfo>, fresh: List<DeviceInfo>): DeviceDiff {
    val oldById = old.associateBy { it.deviceId }
    val freshById = fresh.associateBy { it.deviceId }
    return DeviceDiff(
        added = fresh.filter { it.deviceId !in oldById },
        removed = old.filter { it.deviceId !in freshById },
        reregistered = fresh.filter { f -> oldById[f.deviceId]?.let { it.registrationId != f.registrationId } == true },
    )
}

/**
 * Прилага нов списък с устройства: валидира го, изчислява разликата, изтрива сесиите към премахнатите и
 * пререгистрираните устройства и накрая запазва списъка. Редът е умишлен — при срив между стъпките
 * следващото извикване отново вижда разликата и повтаря изтриването (идемпотентно).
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
