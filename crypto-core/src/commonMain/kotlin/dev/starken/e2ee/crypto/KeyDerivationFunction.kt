package dev.starken.e2ee.crypto

public interface KeyDerivationFunction {
    public fun derive(ikm: SecretBytes, domain: DomainContext, outputLength: Int): SecretBytes
}
