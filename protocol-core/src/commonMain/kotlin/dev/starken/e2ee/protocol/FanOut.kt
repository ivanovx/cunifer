package dev.starken.e2ee.protocol

import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit

public enum class FanOutRole {
    /** Устройство на получателя. */
    RECIPIENT,

    /** Друго устройство на ПОДАТЕЛЯ — получава копие, за да е синхронизиран разговорът. */
    SELF_SYNC,
}

public enum class TargetSessionStatus {
    /** Има сесия и тя съответства на текущата регистрация на устройството. */
    READY,

    /** Няма сесия — нужни са prekey bundle и handshake. */
    NEEDS_SESSION,

    /** Има сесия, но устройството е пререгистрирано (друг registrationId) — сесията е невалидна. */
    STALE_SESSION,
}

public class FanOutTarget(
    public val address: PeerAddress,
    public val registrationId: Int,
    public val role: FanOutRole,
    public val status: TargetSessionStatus,
)

public class FanOutPlan(public val targets: List<FanOutTarget>) {
    public val ready: List<FanOutTarget> get() = targets.filter { it.status == TargetSessionStatus.READY }

    /** Цели без годна сесия (липсва или е остаряла) — за тях първо се вземат и валидират bundles. */
    public val needingSession: List<FanOutTarget> get() = targets.filter { it.status != TargetSessionStatus.READY }

    public val addresses: List<PeerAddress> get() = targets.map { it.address }
}

/**
 * Решава КОЙ получава съобщение: всички устройства на получателя + (по избор) останалите устройства на подателя,
 * без текущото устройство, без дубликати. Липсващ списък с устройства е грешка, не "празен" — иначе устройства
 * тихо биха пропуснали съобщения ([ProtocolError.DeviceListUnavailable]).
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

public class FanOutResult<T>(
    public val successes: Map<PeerAddress, T>,
    public val failures: Map<PeerAddress, ProtocolError>,
) {
    public val isComplete: Boolean get() = failures.isEmpty()
}

/**
 * Изпълнява шифроването към много устройства с ограничен паралелизъм. Грешка на едно устройство
 * ([ProtocolError]) не прекъсва останалите — тя се връща във [FanOutResult.failures]. Всяко друго изключение
 * (бъг, отмяна) се разпространява и отменя незавършените задачи.
 *
 * Сесиите се сериализират поотделно от [SessionLockManager]; тук се ограничава само общата конкурентност.
 */
public class FanOutExecutor(private val maxConcurrency: Int = DEFAULT_CONCURRENCY) {
    init {
        require(maxConcurrency >= 1)
    }

    private sealed class Outcome<T> {
        class Ok<T>(val target: PeerAddress, val value: T) : Outcome<T>()

        class Failed<T>(val target: PeerAddress, val error: ProtocolError) : Outcome<T>()
    }

    public suspend fun <T> execute(targets: List<PeerAddress>, encryptFor: suspend (PeerAddress) -> T): FanOutResult<T> {
        require(targets.toSet().size == targets.size) { "duplicate targets" }
        val semaphore = Semaphore(maxConcurrency)
        val outcomes = coroutineScope {
            targets.map { target ->
                async {
                    semaphore.withPermit {
                        try {
                            Outcome.Ok(target, encryptFor(target))
                        } catch (e: ProtocolError) {
                            Outcome.Failed<T>(target, e)
                        }
                    }
                }
            }.awaitAll()
        }
        val successes = LinkedHashMap<PeerAddress, T>()
        val failures = LinkedHashMap<PeerAddress, ProtocolError>()
        for (o in outcomes) {
            when (o) {
                is Outcome.Ok -> successes[o.target] = o.value
                is Outcome.Failed -> failures[o.target] = o.error
            }
        }
        return FanOutResult(successes, failures)
    }

    public companion object {
        public const val DEFAULT_CONCURRENCY: Int = 8
    }
}
