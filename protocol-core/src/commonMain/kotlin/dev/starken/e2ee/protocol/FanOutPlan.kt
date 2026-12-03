package dev.starken.e2ee.protocol

public class FanOutPlan(public val targets: List<FanOutTarget>) {
    public val ready: List<FanOutTarget> get() = targets.filter { it.status == TargetSessionStatus.READY }

    /** Цели без годна сесия (липсва или е остаряла) — за тях първо се вземат и валидират bundles. */
    public val needingSession: List<FanOutTarget> get() = targets.filter { it.status != TargetSessionStatus.READY }

    public val addresses: List<PeerAddress> get() = targets.map { it.address }
}
