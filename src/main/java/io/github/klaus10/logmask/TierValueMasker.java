package io.github.klaus10.logmask;

import com.fasterxml.jackson.core.JsonStreamContext;
import net.logstash.logback.mask.RegexValueMasker;
import net.logstash.logback.mask.ValueMasker;

import java.util.List;

/**
 * Applies every pattern of one {@link MaskTier} to a value.
 *
 * <p>Each concrete subclass is a no-argument class, which is all logback needs to build it
 * from {@code <valueMasker class="..."/>}. Composing a configuration therefore means
 * listing the tiers you want, using the extension point the encoder already provides:
 *
 * <pre>{@code
 * <jsonGeneratorDecorator class="net.logstash.logback.mask.MaskingJsonGeneratorDecorator">
 *     <valueMasker class="io.github.klaus10.logmask.CredentialMasker"/>
 *     <valueMasker class="io.github.klaus10.logmask.VendorKeyMasker"/>
 *     <valueMasker class="io.github.klaus10.logmask.PersonalDataMasker"/>
 *     <fieldMasker class="io.github.klaus10.logmask.SensitiveFieldNameMasker"/>
 * </jsonGeneratorDecorator>
 * }</pre>
 *
 * <p>An earlier version of this library subclassed {@code MaskingJsonGeneratorDecorator}
 * instead, overriding {@code start()} to register patterns before calling {@code super}.
 * That worked, but it assumed the superclass compiles its patterns during {@code start()}
 * and not before - an assumption no part of the upstream API makes. A release that
 * validated earlier would have left the decorator registered and masking nothing, which
 * is the exact failure this library exists to catch.
 *
 * <p>The delegation to {@link RegexValueMasker} is deliberate: matching and replacing is
 * upstream's job, and reimplementing it here would be a second place for the semantics to
 * drift.
 */
public abstract class TierValueMasker implements ValueMasker {

    private final MaskTier tier;
    private final List<ValueMasker> maskers;

    protected TierValueMasker(MaskTier tier) {
        this.tier = tier;
        this.maskers = MaskingPatterns.of(tier).stream()
                .map(rule -> (ValueMasker) new RegexValueMasker(rule.regex(), rule.mask()))
                .toList();
    }

    public MaskTier tier() {
        return tier;
    }

    /** How many patterns this tier applies. */
    public int patternCount() {
        return maskers.size();
    }

    /**
     * {@inheritDoc}
     *
     * <p>Returns {@code null} when no pattern matched, which is how the encoder is told to
     * leave the value alone. Each pattern sees the output of the previous one, so a line
     * carrying two different kinds of secret has both removed.
     */
    @Override
    public Object mask(JsonStreamContext context, Object value) {
        Object current = value;
        boolean masked = false;

        for (ValueMasker masker : maskers) {
            Object result = masker.mask(context, current);
            if (result != null) {
                current = result;
                masked = true;
            }
        }

        return masked ? current : null;
    }
}
