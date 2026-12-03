package dev.starken.e2ee.protocol

import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

public class InMemoryDeviceDirectory : DeviceDirectory {
    private val mutex = Mutex()
    private val lists = HashMap<String, List<DeviceInfo>>()

    override suspend fun getDevices(userId: String): List<DeviceInfo>? = mutex.withLock { lists[userId] }

    override suspend fun setDevices(userId: String, devices: List<DeviceInfo>) {
        mutex.withLock { lists[userId] = devices.toList() }
    }
}
