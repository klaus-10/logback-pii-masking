package io.github.klaus10.logmask;

/**
 * Provider-issued API keys, each anchored to its issuer's documented prefix.
 *
 * <p>Register with {@code <valueMasker class="io.github.klaus10.logmask.VendorKeyMasker"/>}.
 * The patterns are listed in {@link MaskingPatterns} under {@link MaskTier#VENDOR_KEYS}.
 */
public class VendorKeyMasker extends TierValueMasker {

    public VendorKeyMasker() {
        super(MaskTier.VENDOR_KEYS);
    }
}
