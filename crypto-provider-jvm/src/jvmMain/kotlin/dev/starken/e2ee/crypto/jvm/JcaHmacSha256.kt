package dev.starken.e2ee.crypto.jvm

import dev.starken.e2ee.crypto.CryptoException
import dev.starken.e2ee.crypto.HmacSha256
import java.security.GeneralSecurityException
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

public class JcaHmacSha256 : HmacSha256 {
    override fun mac(key: ByteArray, data: ByteArray): ByteArray {
        try {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(key, "HmacSHA256"))
            return mac.doFinal(data)
        } catch (e: GeneralSecurityException) {
            throw CryptoException.ProviderFailure(cause = e)
        }
    }
}
