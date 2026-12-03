package dev.starken.e2ee.protocol

/**
 * Политика за поддръжка на prekeys.
 *
 * - [signedPreKeyRotationMillis]: на колко време се прави нов signed prekey (по подразбиране 7 дни).
 * - [signedPreKeyRetentionMillis]: докога остарелият signed prekey се пази, за да се дешифрират закъснели първи
 *   съобщения (по подразбиране 30 дни). Трябва да е >= [BundlePolicy.maxSignedPreKeyAgeMillis], иначе инициатор, който
 *   още счита ключа за валиден, би получил [ProtocolError.KeyExpiredOrRotated].
 * - one-time prekeys: когато сървърът е останал с по-малко от [oneTimePreKeyLowWatermark], се качват нови до
 *   [oneTimePreKeyTarget].
 * - one-time ML-KEM prekeys: същите прагове се прилагат, когато [PreKeyManager.maintain] получи броя им от сървъра.
 */
public class PreKeyPolicy(
    public val signedPreKeyRotationMillis: Long = 7L * 24 * 60 * 60 * 1000,
    public val signedPreKeyRetentionMillis: Long = 30L * 24 * 60 * 60 * 1000,
    public val oneTimePreKeyLowWatermark: Int = 20,
    public val oneTimePreKeyTarget: Int = 100,
) {
    init {
        require(signedPreKeyRotationMillis >= 1) { "rotation interval must be positive" }
        require(signedPreKeyRetentionMillis >= signedPreKeyRotationMillis) { "retention must not be shorter than rotation" }
        require(oneTimePreKeyLowWatermark >= 0) { "low watermark must be non-negative" }
        require(oneTimePreKeyTarget > oneTimePreKeyLowWatermark) { "target must exceed the low watermark" }
        require(oneTimePreKeyTarget <= PreKeyFactory.MAX_BATCH) { "target must be at most ${PreKeyFactory.MAX_BATCH}" }
    }
}
