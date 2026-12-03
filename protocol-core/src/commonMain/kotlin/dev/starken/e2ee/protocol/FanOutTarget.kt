package dev.starken.e2ee.protocol

public class FanOutTarget(
    public val address: PeerAddress,
    public val registrationId: Int,
    public val role: FanOutRole,
    public val status: TargetSessionStatus,
)
