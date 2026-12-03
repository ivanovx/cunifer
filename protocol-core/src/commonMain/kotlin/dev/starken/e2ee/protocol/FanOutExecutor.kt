package dev.starken.e2ee.protocol

import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit

/**
 * Изпълнява шифроването към много устройства с ограничен паралелизъм. Грешка на едно устройство
 * ([ProtocolError]) се връща във [FanOutResult.failures]; други изключения се разпространяват.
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
        for (outcome in outcomes) {
            when (outcome) {
                is Outcome.Ok -> successes[outcome.target] = outcome.value
                is Outcome.Failed -> failures[outcome.target] = outcome.error
            }
        }
        return FanOutResult(successes, failures)
    }

    public companion object {
        public const val DEFAULT_CONCURRENCY: Int = 8
    }
}
