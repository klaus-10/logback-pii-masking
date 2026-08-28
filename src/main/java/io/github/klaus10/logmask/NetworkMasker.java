package io.github.klaus10.logmask;

/**
 * IP and MAC addresses. Opt-in - see {@link MaskTier#NETWORK}.
 *
 * <p>Register with {@code <valueMasker class="io.github.klaus10.logmask.NetworkMasker"/>}.
 * The patterns are listed in {@link MaskingPatterns} under {@link MaskTier#NETWORK}.
 */
public class NetworkMasker extends TierValueMasker {

    public NetworkMasker() {
        super(MaskTier.NETWORK);
    }
}
