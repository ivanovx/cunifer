package dev.starken.e2ee.protocol.storage

import dev.starken.e2ee.protocol.DeviceDirectory
import dev.starken.e2ee.protocol.DeviceInfo

public class PersistentDeviceDirectory internal constructor(
    private val blobs: BlobStore,
    private val protector: AtRestProtector,
) : DeviceDirectory {
    override suspend fun getDevices(userId: String): List<DeviceInfo>? =
        blobs.transaction { tx ->
            val key = StoreKeys.user(userId)
            tx.get(Tables.DEVICES, key)?.let {
                StateCodec.decodeDevices(protector.openFrom(Tables.DEVICES, key, it))
            }
        }

    override suspend fun setDevices(userId: String, devices: List<DeviceInfo>) {
        blobs.transaction { tx ->
            val key = StoreKeys.user(userId)
            tx.put(Tables.DEVICES, key, protector.sealTo(Tables.DEVICES, key, StateCodec.encodeDevices(devices)))
        }
    }
}
