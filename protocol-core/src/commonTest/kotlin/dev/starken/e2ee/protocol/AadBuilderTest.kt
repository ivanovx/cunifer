package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.PublicKeyBytes
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class AadBuilderTest {
    private fun key(b: Int) = PublicKeyBytes(ByteArray(32) { b.toByte() })
    private val alice = PeerAddress("alice", 1)
    private val bob = PeerAddress("bob", 2)
    private val header = ByteArray(43) { it.toByte() }
    private val ctx = PairwiseContext(alice, bob, key(1), key(2))

    private fun base(
        version: Int = 1,
        suite: Int = 1,
        h: ByteArray = header,
        c: PairwiseContext = ctx,
        app: ByteArray = ByteArray(0),
    ) = AadBuilder.pairwise(version, suite, h, c, app).toHexString()

    @Test
    fun deterministic() {
        assertContentEquals(
            AadBuilder.pairwise(1, 1, header, ctx, ByteArray(0)),
            AadBuilder.pairwise(1, 1, header, ctx, ByteArray(0)),
        )
    }

    @Test
    fun everyFieldChangesTheAad() {
        val variants = listOf(
            base(),
            base(version = 2),
            base(suite = 2),
            base(h = header.copyOf().also { it[42] = 99 }),
            base(c = PairwiseContext(bob, alice, key(2), key(1))), // обърната посока
            base(c = PairwiseContext(alice, bob, key(9), key(2))),
            base(c = PairwiseContext(alice, bob, key(1), key(9))),
            base(c = PairwiseContext(PeerAddress("alice", 3), bob, key(1), key(2))),
            base(app = byteArrayOf(1)),
        )
        assertEquals(variants.size, variants.toSet().size)
    }

    @Test
    fun fieldBoundariesAreUnambiguous() {
        val a = PairwiseContext(PeerAddress("ab", 1), PeerAddress("c", 1), key(1), key(2))
        val b = PairwiseContext(PeerAddress("a", 1), PeerAddress("bc", 1), key(1), key(2))
        assertEquals(false, base(c = a) == base(c = b))
    }

    @Test
    fun packetOverloadUsesItsCanonicalHeader() {
        val p = WirePacket(1, 1, PacketType.MESSAGE, key(5), 0, 3, ByteArray(16))
        assertContentEquals(
            AadBuilder.pairwise(p, ctx),
            AadBuilder.pairwise(1, 1, p.headerBytes(), ctx, ByteArray(0)),
        )
    }

    @Test
    fun groupScopeDiffersFromPairwiseAndBindsEpochAndGroup() {
        val g1 = AadBuilder.group(1, 1, header, GroupId("g"), alice, 1).toHexString()
        val g2 = AadBuilder.group(1, 1, header, GroupId("g"), alice, 2).toHexString()
        val g3 = AadBuilder.group(1, 1, header, GroupId("h"), alice, 1).toHexString()
        assertEquals(3, setOf(g1, g2, g3, base()).size - 1)
    }

    @Test
    fun oversizedAppContextIsRejected() {
        assertFailsWith<IllegalArgumentException> { base(app = ByteArray(AadBuilder.MAX_APP_CONTEXT_BYTES + 1)) }
    }
}
