package dev.starken.e2ee.protocol.storage

/** Тестов backend: пази редовете в паметта, брои commit-и и може да симулира повреда на commit. */
class FakeBlobBackend(initial: List<BlobRow> = emptyList()) : BlobBackend {
    private val rows = LinkedHashMap<String, BlobRow>()
    var failNextCommit = false
    val commits = ArrayList<List<BlobChange>>()

    init {
        initial.forEach { rows["${it.table}/${it.key}"] = it }
    }

    override suspend fun loadAll(): List<BlobRow> = rows.values.toList()

    override suspend fun commit(changes: List<BlobChange>) {
        if (failNextCommit) {
            failNextCommit = false
            throw IllegalStateException("simulated backend failure")
        }
        // атомарно: приложи всичко или нищо (тук е тривиално, защото не може да се провали по средата)
        commits += changes
        for (c in changes) {
            val composite = "${c.table}/${c.key}"
            val value = c.value
            if (value == null) rows.remove(composite) else rows[composite] = BlobRow(c.table, c.key, value)
        }
    }

    fun valueOf(table: String, key: String): ByteArray? = rows["$table/$key"]?.value
}
