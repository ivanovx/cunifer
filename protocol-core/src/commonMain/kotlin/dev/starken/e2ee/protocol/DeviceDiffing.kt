package dev.starken.e2ee.protocol

public fun diffDevices(old: List<DeviceInfo>, fresh: List<DeviceInfo>): DeviceDiff {
    val oldById = old.associateBy { it.deviceId }
    val freshById = fresh.associateBy { it.deviceId }
    return DeviceDiff(
        added = fresh.filter { it.deviceId !in oldById },
        removed = old.filter { it.deviceId !in freshById },
        reregistered = fresh.filter { f -> oldById[f.deviceId]?.let { it.registrationId != f.registrationId } == true },
    )
}
