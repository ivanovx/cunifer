package dev.starken.e2ee.protocol

public class FanOutResult<T>(
    public val successes: Map<PeerAddress, T>,
    public val failures: Map<PeerAddress, ProtocolError>,
) {
    public val isComplete: Boolean get() = failures.isEmpty()
}
