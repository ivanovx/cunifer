package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.jvm.JvmCryptoSuite
import dev.starken.e2ee.crypto.jvm.AeadKind
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class FanOutPlannerTest {
    private val suite = JvmCryptoSuite.create(AeadKind.AES_256_GCM)
    private val local = PeerAddress("alice", 1)
    private val identities = InMemoryIdentityKeyStore(local, IdentityKeyPair.generate(suite), 100)
    private val directory = InMemoryDeviceDirectory()
    private val sessions = FakeSessionIndex()
    private val planner = FanOutPlanner(identities, directory, sessions)

    private suspend fun setup() {
        directory.setDevices("bob", listOf(DeviceInfo(2, 10), DeviceInfo(3, 11)))
        directory.setDevices("alice", listOf(DeviceInfo(1, 100), DeviceInfo(2, 200)))
        sessions.registrations[PeerAddress("bob", 2)] = 10 // READY
        // bob.3 — без сесия
        sessions.registrations[PeerAddress("alice", 2)] = 999 // STALE (регистрацията е сменена)
    }

    @Test
    fun targetsAreRecipientDevicesPlusOwnOtherDevicesWithoutTheCurrentOne() = runTest {
        setup()
        val plan = planner.plan("bob")
        assertEquals(
            listOf(PeerAddress("bob", 2), PeerAddress("bob", 3), PeerAddress("alice", 2)),
            plan.addresses,
        )
        val byAddress = plan.targets.associateBy { it.address }
        assertEquals(TargetSessionStatus.READY, byAddress.getValue(PeerAddress("bob", 2)).status)
        assertEquals(TargetSessionStatus.NEEDS_SESSION, byAddress.getValue(PeerAddress("bob", 3)).status)
        assertEquals(TargetSessionStatus.STALE_SESSION, byAddress.getValue(PeerAddress("alice", 2)).status)
        assertEquals(FanOutRole.SELF_SYNC, byAddress.getValue(PeerAddress("alice", 2)).role)
        assertEquals(FanOutRole.RECIPIENT, byAddress.getValue(PeerAddress("bob", 3)).role)
        assertEquals(listOf(PeerAddress("bob", 2)), plan.ready.map { it.address })
        assertEquals(2, plan.needingSession.size)
    }

    @Test
    fun selfSyncCanBeDisabled() = runTest {
        setup()
        assertEquals(listOf(PeerAddress("bob", 2), PeerAddress("bob", 3)), planner.plan("bob", includeSelfSync = false).addresses)
    }

    @Test
    fun messageToSelfTargetsOnlyOwnOtherDevicesOnce() = runTest {
        setup()
        val plan = planner.plan("alice")
        assertEquals(listOf(PeerAddress("alice", 2)), plan.addresses)
        assertEquals(FanOutRole.RECIPIENT, plan.targets.single().role)
    }

    @Test
    fun missingDeviceListsAreAnErrorNotAnEmptyPlan() = runTest {
        directory.setDevices("alice", listOf(DeviceInfo(1, 100)))
        assertFailsWith<ProtocolError.DeviceListUnavailable> { planner.plan("bob") } // списък на bob не е получаван
        directory.setDevices("bob", listOf(DeviceInfo(2, 10)))
        directory.setDevices("alice", emptyList()) // известен, празен: няма други устройства
        assertEquals(listOf(PeerAddress("bob", 2)), planner.plan("bob").addresses)
    }

    @Test
    fun missingOwnListIsAnErrorWhenSelfSyncIsRequested() = runTest {
        directory.setDevices("bob", listOf(DeviceInfo(2, 10)))
        assertFailsWith<ProtocolError.DeviceListUnavailable> { planner.plan("bob") }
        assertEquals(1, planner.plan("bob", includeSelfSync = false).targets.size)
    }

    @Test
    fun reconcileThenPlanRebuildsSessionsForReregisteredDevices() = runTest {
        setup()
        DeviceListReconciler(directory, sessions).reconcile("bob", listOf(DeviceInfo(2, 77), DeviceInfo(3, 11)))
        val byAddress = planner.plan("bob", includeSelfSync = false).targets.associateBy { it.address }
        assertEquals(TargetSessionStatus.NEEDS_SESSION, byAddress.getValue(PeerAddress("bob", 2)).status) // сесията е изтрита
    }
}
