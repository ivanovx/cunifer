package dev.starken.e2ee.protocol

/** Кеш на авторитетния списък с устройства (обикновено идва от сървъра) — по потребител. */
public interface DeviceDirectory {
    /** `null` = списъкът за този потребител никога не е получаван (различно от празен списък). */
    public suspend fun getDevices(userId: String): List<DeviceInfo>?

    public suspend fun setDevices(userId: String, devices: List<DeviceInfo>)
}
