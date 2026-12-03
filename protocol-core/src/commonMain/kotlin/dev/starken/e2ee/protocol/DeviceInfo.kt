package dev.starken.e2ee.protocol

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
