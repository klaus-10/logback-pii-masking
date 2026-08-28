package io.github.klaus10.logmask;

import ch.qos.logback.core.Context;
import ch.qos.logback.core.spi.ContextAware;
import ch.qos.logback.core.spi.ContextAwareBase;
import ch.qos.logback.core.status.Status;
import net.logstash.logback.mask.MaskingJsonGeneratorDecorator;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * A {@link MaskingJsonGeneratorDecorator} preloaded with the patterns in {@link
 * MaskingPatterns}, selectable by {@link MaskTier}.
 *
 * <pre>{@code
 * <encoder class="net.logstash.logback.encoder.LogstashEncoder">
 *     <jsonGeneratorDecorator class="io.github.klaus10.logmask.PiiMaskingDecorator">
 *         <tier>CREDENTIALS</tier>
 *         <tier>VENDOR_KEYS</tier>
 *         <tier>PERSONAL</tier>
 *         <tier>FINANCIAL</tier>
 *     </jsonGeneratorDecorator>
 * </encoder>
 * }</pre>
 *
 * <p>With no {@code <tier>} at all, {@link MaskingPatterns#DEFAULT_TIERS} applies:
 * credentials, vendor keys and personal data. {@code FINANCIAL} and {@code NETWORK} are
 * opt-in - see {@link MaskTier} for why.
 *
 * <p>Everything the superclass accepts still works, so a project can add its own
 * {@code <path>} and {@code <valueMask>} entries alongside these.
 *
 * <h2>Why the patterns are not in an XML fragment</h2>
 *
 * <p>They were, in the first version of this library, as an {@code <included>} file meant
 * to be pulled into the decorator. It does not work: logback loads the include, finds no
 * rule for its contents in that position, and applies nothing - silently, with a config
 * that starts cleanly and masks nothing. The same class of failure this library exists to
 * catch. Holding the patterns in Java removes the possibility.
 */
public class PiiMaskingDecorator extends MaskingJsonGeneratorDecorator implements ContextAware {

    // MaskingJsonGeneratorDecorator implements LifeCycle but not ContextAware, so it has
    // no way to report anything. Implementing it here is what lets a mistyped <tier> show
    // up in logback's own startup output instead of silently disabling a tier - the exact
    // class of silent misconfiguration this library exists to catch.
    private final ContextAwareBase status = new ContextAwareBase(this);

    private final Set<MaskTier> tiers = new LinkedHashSet<>();
    private final List<String> unrecognisedTiers = new ArrayList<>();
    private boolean maskCommonFieldNames = true;

    /**
     * Enables one tier. Called by logback for each {@code <tier>} element.
     *
     * <p>Accepts any capitalisation and treats {@code -} as {@code _}, so
     * {@code vendor-keys} and {@code VENDOR_KEYS} both work.
     */
    public void addTier(String tier) {
        if (tier == null || tier.isBlank()) {
            return;
        }
        String normalised = tier.strip().replace('-', '_').toUpperCase(Locale.ROOT);
        try {
            tiers.add(MaskTier.valueOf(normalised));
        } catch (IllegalArgumentException e) {
            // Recorded rather than thrown, so start() can report it through logback's
            // status system with the list of valid names. Failing here would abort the
            // whole configuration over a typo in one element.
            unrecognisedTiers.add(tier);
        }
    }

    /**
     * Whether to mask {@link MaskingPatterns#COMMON_SENSITIVE_FIELD_NAMES} by field name.
     * On unless set to false.
     */
    public void setMaskCommonFieldNames(boolean maskCommonFieldNames) {
        this.maskCommonFieldNames = maskCommonFieldNames;
    }

    @Override
    public void start() {
        for (String bad : unrecognisedTiers) {
            addError("Unknown <tier> '" + bad + "'. Valid tiers: "
                    + java.util.Arrays.toString(MaskTier.values()));
        }

        List<MaskTier> enabled = tiers.isEmpty() ? MaskingPatterns.DEFAULT_TIERS : List.copyOf(tiers);

        if (maskCommonFieldNames) {
            // By name, and therefore free: no pattern has to recognise the contents. The
            // upstream documentation is explicit that this is much cheaper than matching
            // by value, so it goes first.
            MaskingPatterns.COMMON_SENSITIVE_FIELD_NAMES.forEach(this::addPath);
        }

        for (MaskingPatterns.Rule rule : MaskingPatterns.of(enabled)) {
            ValueMask valueMask = new ValueMask();
            valueMask.addValue(rule.regex());
            valueMask.setMask(rule.mask());
            addValueMask(valueMask);
        }

        // At INFO so it appears in logback's own startup output. A masking configuration
        // that is not doing what its author thinks is the failure mode of this whole
        // area; saying out loud what was enabled is the cheapest guard against it.
        addInfo("PII masking enabled. Tiers: " + enabled
                + ", value patterns: " + MaskingPatterns.of(enabled).size()
                + ", field names: " + (maskCommonFieldNames
                        ? MaskingPatterns.COMMON_SENSITIVE_FIELD_NAMES.size() : 0));

        super.start();
    }

    /** The tiers this decorator will apply, resolved the same way {@link #start()} does. */
    public List<MaskTier> resolvedTiers() {
        return tiers.isEmpty() ? MaskingPatterns.DEFAULT_TIERS : List.copyOf(tiers);
    }

    @Override
    public void setContext(Context context) {
        status.setContext(context);
    }

    @Override
    public Context getContext() {
        return status.getContext();
    }

    @Override
    public void addStatus(Status s) {
        status.addStatus(s);
    }

    @Override
    public void addInfo(String msg) {
        status.addInfo(msg);
    }

    @Override
    public void addInfo(String msg, Throwable t) {
        status.addInfo(msg, t);
    }

    @Override
    public void addWarn(String msg) {
        status.addWarn(msg);
    }

    @Override
    public void addWarn(String msg, Throwable t) {
        status.addWarn(msg, t);
    }

    @Override
    public void addError(String msg) {
        status.addError(msg);
    }

    @Override
    public void addError(String msg, Throwable t) {
        status.addError(msg, t);
    }
}
