package dev.starken.e2ee.protocol

public class DeviceDiff(
    public val added: List<DeviceInfo>,
    public val removed: List<DeviceInfo>,
    /** Същият deviceId, нов registrationId (стойността е НОВАТА информация). */
    public val reregistered: List<DeviceInfo>,
) {
    public val isEmpty: Boolean get() = added.isEmpty() && removed.isEmpty() && reregistered.isEmpty()
}
