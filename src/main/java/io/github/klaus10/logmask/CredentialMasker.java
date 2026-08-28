package io.github.klaus10.logmask;

/**
 * Tokens, password hashes, private keys and credentials embedded in URLs and connection strings.
 *
 * <p>Register with {@code <valueMasker class="io.github.klaus10.logmask.CredentialMasker"/>}.
 * The patterns are listed in {@link MaskingPatterns} under {@link MaskTier#CREDENTIALS}.
 */
public class CredentialMasker extends TierValueMasker {

    public CredentialMasker() {
        super(MaskTier.CREDENTIALS);
    }
}
