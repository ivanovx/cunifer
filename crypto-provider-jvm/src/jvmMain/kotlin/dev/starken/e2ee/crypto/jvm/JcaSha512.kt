package dev.starken.e2ee.crypto.jvm

import dev.starken.e2ee.crypto.Sha512
import java.security.MessageDigest

public class JcaSha512 : Sha512 {
    override fun digest(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-512").digest(data)
}
