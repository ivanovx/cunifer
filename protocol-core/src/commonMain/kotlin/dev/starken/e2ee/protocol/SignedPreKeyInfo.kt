package dev.starken.e2ee.protocol

/** Metadata for a stored signed prekey; contains no secret material. */
public class SignedPreKeyInfo(public val id: Int, public val timestampMillis: Long)
