package io.github.klaus10.logmask;

/**
 * Payment card numbers and IBANs. Opt-in - see {@link MaskTier#FINANCIAL}.
 *
 * <p>Register with {@code <valueMasker class="io.github.klaus10.logmask.FinancialMasker"/>}.
 * The patterns are listed in {@link MaskingPatterns} under {@link MaskTier#FINANCIAL}.
 */
public class FinancialMasker extends TierValueMasker {

    public FinancialMasker() {
        super(MaskTier.FINANCIAL);
    }
}
