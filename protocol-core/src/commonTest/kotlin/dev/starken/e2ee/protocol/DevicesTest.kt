package dev.starken.e2ee.protocol

import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

class DevicesTest {
    private fun d(id: Int, reg: Int) = DeviceInfo(id, reg)

    @Test
    fun diffClassifiesAddedRemovedAndReregistered() {
        val diff = diffDevices(listOf(d(2, 10), d(3, 11)), listOf(d(3, 99), d(4, 12)))
        assertEquals(listOf(d(4, 12)), diff.added)
        assertEquals(listOf(d(2, 10)), diff.removed)
        assertEquals(listOf(d(3, 99)), diff.reregistered)
        assertTrue(diffDevices(listOf(d(1, 1)), listOf(d(1, 1))).isEmpty)
    }

    @Test
    fun reconcileDropsSessionsOfRemovedAndReregisteredDevicesOnly() = runTest {
        val directory = InMemoryDeviceDirectory()
        val sessions = FakeSessionIndex()
        val bob = "bob"
        directory.setDevices(bob, listOf(d(2, 10), d(3, 11), d(5, 13)))
        listOf(2 to 10, 3 to 11, 5 to 13).forEach { (id, reg) -> sessions.registrations[PeerAddress(bob, id)] = reg }

        val reconciler = DeviceListReconciler(directory, sessions)
        val diff = reconciler.reconcile(bob, listOf(d(5, 13), d(3, 99), d(4, 12)))

        assertEquals(listOf(PeerAddress(bob, 2), PeerAddress(bob, 3)).toSet(), sessions.deleted.toSet())
        assertEquals(13, sessions.registrations[PeerAddress(bob, 5)]) // непроменено устройство — сесията остава
        assertEquals(listOf(d(3, 99), d(4, 12), d(5, 13)), directory.getDevices(bob)) // сортиран
        assertEquals(1, diff.added.size)

        // идемпотентно
        sessions.deleted.clear()
        assertTrue(reconciler.reconcile(bob, listOf(d(5, 13), d(3, 99), d(4, 12))).isEmpty)
        assertTrue(sessions.deleted.isEmpty())
    }

    @Test
    fun firstFetchTreatsEverythingAsAdded() = runTest {
        val reconciler = DeviceListReconciler(InMemoryDeviceDirectory(), FakeSessionIndex())
        assertEquals(2, reconciler.reconcile("bob", listOf(d(1, 1), d(2, 2))).added.size)
    }

    @Test
    fun invalidListsAreRejectedAndNothingChanges() = runTest {
        val directory = InMemoryDeviceDirectory()
        val reconciler = DeviceListReconciler(directory, FakeSessionIndex(), maxDevices = 2)
        assertFailsWith<ProtocolError.InvalidDeviceList> { reconciler.reconcile("bob", listOf(d(1, 1), d(1, 2))) }
        assertFailsWith<ProtocolError.InvalidDeviceList> { reconciler.reconcile("bob", listOf(d(1, 1), d(2, 1), d(3, 1))) }
        assertNull(directory.getDevices("bob"))
    }

    @Test
    fun unknownAndEmptyListsAreDistinct() = runTest {
        val directory = InMemoryDeviceDirectory()
        assertNull(directory.getDevices("bob"))
        directory.setDevices("bob", emptyList())
        assertEquals(emptyList(), directory.getDevices("bob"))
    }
}
