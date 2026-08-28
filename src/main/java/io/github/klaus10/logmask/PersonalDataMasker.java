package io.github.klaus10.logmask;

/**
 * Directly identifying personal data with a recognisable structure.
 *
 * <p>Register with {@code <valueMasker class="io.github.klaus10.logmask.PersonalDataMasker"/>}.
 * The patterns are listed in {@link MaskingPatterns} under {@link MaskTier#PERSONAL}.
 */
public class PersonalDataMasker extends TierValueMasker {

    public PersonalDataMasker() {
        super(MaskTier.PERSONAL);
    }
}
