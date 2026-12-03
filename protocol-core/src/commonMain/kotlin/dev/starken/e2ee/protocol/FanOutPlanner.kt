package dev.starken.e2ee.protocol

/**
 * Решава кои устройства получават съобщение: получателят и (по избор) останалите устройства на подателя.
 * Липсващ списък е грешка, не празен резултат ([ProtocolError.DeviceListUnavailable]).
 */
public class FanOutPlanner(
    private val identities: IdentityKeyStore,
    private val directory: DeviceDirectory,
    private val sessions: SessionIndex,
) {
    public suspend fun plan(recipientUserId: String, includeSelfSync: Boolean = true): FanOutPlan {
        val local = identities.getLocalAddress()
        val targets = LinkedHashMap<PeerAddress, FanOutTarget>()

        suspend fun collect(userId: String, role: FanOutRole) {
            val devices = directory.getDevices(userId) ?: throw ProtocolError.DeviceListUnavailable()
            for (device in devices) {
                val address = PeerAddress(userId, device.deviceId)
                if (address == local || address in targets) continue
                val sessionRegistration = sessions.sessionRegistrationId(address)
                val status = when {
                    sessionRegistration == null -> TargetSessionStatus.NEEDS_SESSION
                    sessionRegistration != device.registrationId -> TargetSessionStatus.STALE_SESSION
                    else -> TargetSessionStatus.READY
                }
                targets[address] = FanOutTarget(address, device.registrationId, role, status)
            }
        }

        collect(recipientUserId, FanOutRole.RECIPIENT)
        if (includeSelfSync && recipientUserId != local.userId) collect(local.userId, FanOutRole.SELF_SYNC)
        return FanOutPlan(targets.values.toList())
    }
}
