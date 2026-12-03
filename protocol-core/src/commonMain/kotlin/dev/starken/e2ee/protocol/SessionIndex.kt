package dev.starken.e2ee.protocol

/**
 * Минималният изглед към сесиите, нужен за fan-out и reconcile. [sessionRegistrationId] е registrationId
 * на отдалеченото устройство към момента на handshake (или `null`).
 */
public interface SessionIndex {
    public suspend fun sessionRegistrationId(peer: PeerAddress): Int?

    public suspend fun deleteSession(peer: PeerAddress)
}
