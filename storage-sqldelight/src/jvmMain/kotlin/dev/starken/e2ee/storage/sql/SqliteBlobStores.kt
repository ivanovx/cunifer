package dev.starken.e2ee.storage.sql

import app.cash.sqldelight.driver.jdbc.sqlite.JdbcSqliteDriver

/** Удобни фабрики за JVM. Схемата се създава идемпотентно (`CREATE TABLE IF NOT EXISTS`). */
object SqliteBlobStores {
    /** База само в паметта (изчезва при затваряне) — за тестове. */
    fun inMemory(): SqlDelightBlobStore = open(JdbcSqliteDriver.IN_MEMORY)

    /** Файлова база. Подай пълен път; шифроването на съдържанието е отговорност на AtRestProtector. */
    fun file(path: String): SqlDelightBlobStore = open("jdbc:sqlite:$path")

    private fun open(url: String): SqlDelightBlobStore {
        val driver = JdbcSqliteDriver(url)
        BlobDatabase.Schema.create(driver)
        return SqlDelightBlobStore(BlobDatabase(driver))
    }
}
