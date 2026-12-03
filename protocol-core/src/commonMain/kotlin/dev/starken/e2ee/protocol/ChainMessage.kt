package dev.starken.e2ee.protocol

import dev.starken.e2ee.crypto.SecretBytes

/** Ключ за съобщение с номер [number]; [seed] се разгръща през [RatchetKdf.expandMessageKey]. */
public class ChainMessage(public val number: Long, public val seed: SecretBytes)
