package dev.starken.e2ee.storage.sql

import app.cash.sqldelight.driver.jdbc.sqlite.JdbcSqliteDriver
import java.util.Properties

/** Удобни фабрики за JVM. Схемата се създава идемпотентно (`CREATE TABLE IF NOT EXISTS`). */
public object SqliteBlobStores {
    /** База само в паметта (изчезва при затваряне) — за тестове. */
    @JvmStatic
    public fun inMemory(): SqlDelightBlobStore = open(JdbcSqliteDriver.IN_MEMORY, Properties())

    /**
     * Файлова база с трайност за продукция: `journal_mode=WAL` (атомарни commit-и, четене по време на запис) и
     * `synchronous=FULL` (commit-ът е на диска преди да се върне). Подай пълен път; шифроването на съдържанието е
     * отговорност на AtRestProtector.
     */
    @JvmStatic
    public fun file(path: String): SqlDelightBlobStore {
        val properties = Properties()
        properties.setProperty("journal_mode", "WAL")
        properties.setProperty("synchronous", "FULL")
        return open("jdbc:sqlite:$path", properties)
    }

    private fun open(url: String, properties: Properties): SqlDelightBlobStore {
        val driver = JdbcSqliteDriver(url, properties)
        BlobDatabase.Schema.create(driver)
        return SqlDelightBlobStore(BlobDatabase(driver))
    }
}
