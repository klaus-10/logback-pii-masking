package io.github.klaus10.logmask;

import ch.qos.logback.core.Context;
import ch.qos.logback.core.ContextBase;
import ch.qos.logback.core.status.Status;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

@DisplayName("tier selection")
class TierSelectionTest {

    @Test
    @DisplayName("no tier configured means the documented defaults")
    void defaultsWhenNoneGiven() {
        assertThat(new PiiMaskingDecorator().resolvedTiers())
                .isEqualTo(MaskingPatterns.DEFAULT_TIERS)
                .contains(MaskTier.CREDENTIALS, MaskTier.VENDOR_KEYS, MaskTier.PERSONAL)
                .doesNotContain(MaskTier.FINANCIAL, MaskTier.NETWORK);
    }

    @Test
    @DisplayName("tier names are case- and hyphen-insensitive")
    void tierNamesAreForgiving() {
        PiiMaskingDecorator decorator = new PiiMaskingDecorator();
        decorator.addTier("vendor-keys");
        decorator.addTier("  Financial  ");

        assertThat(decorator.resolvedTiers())
                .containsExactly(MaskTier.VENDOR_KEYS, MaskTier.FINANCIAL);
    }

    @Test
    @DisplayName("naming a tier replaces the defaults rather than adding to them")
    void anExplicitTierIsTheWholeSelection() {
        // Worth asserting because the opposite is a reasonable guess, and guessing wrong
        // means somebody believes CREDENTIALS is on when only NETWORK is.
        PiiMaskingDecorator decorator = new PiiMaskingDecorator();
        decorator.addTier("NETWORK");

        assertThat(decorator.resolvedTiers()).containsExactly(MaskTier.NETWORK);
    }

    @Test
    @DisplayName("an unknown tier is reported, not swallowed and not fatal")
    void unknownTierIsReported() {
        // The whole point of this library is that silent misconfiguration is the enemy.
        // A typo here must appear in logback's status output rather than quietly
        // disabling a tier the author believes is on.
        Context context = new ContextBase();
        PiiMaskingDecorator decorator = new PiiMaskingDecorator();
        decorator.setContext(context);
        decorator.addTier("CREDENTIALS");
        decorator.addTier("PERSONNEL");

        decorator.start();

        assertThat(decorator.isStarted()).isTrue();
        assertThat(context.getStatusManager().getCopyOfStatusList())
                .anySatisfy(s -> {
                    assertThat(s.getLevel()).isEqualTo(Status.ERROR);
                    assertThat(s.getMessage()).contains("PERSONNEL").contains("CREDENTIALS");
                });
    }

    @Test
    @DisplayName("what was enabled is announced at startup")
    void announcesItsConfiguration() {
        Context context = new ContextBase();
        PiiMaskingDecorator decorator = new PiiMaskingDecorator();
        decorator.setContext(context);
        decorator.start();

        assertThat(context.getStatusManager().getCopyOfStatusList())
                .anySatisfy(s -> assertThat(s.getMessage())
                        .contains("PII masking enabled")
                        .contains("CREDENTIALS"));
    }

    @Test
    @DisplayName("a tier's rules are all non-empty and compile")
    void everyRuleIsAValidRegex() {
        for (MaskTier tier : MaskTier.values()) {
            assertThat(MaskingPatterns.of(tier)).isNotEmpty();
            for (MaskingPatterns.Rule rule : MaskingPatterns.of(tier)) {
                assertThat(rule.name()).isNotBlank();
                assertThat(rule.mask()).isNotBlank();
                // Compiles here rather than failing inside the encoder at first use.
                java.util.regex.Pattern.compile(rule.regex());
            }
        }
    }
}
