package io.github.klaus10.logmask;

import net.logstash.logback.mask.FieldMasker;
import net.logstash.logback.mask.ValueMasker;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.Arrays;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

@DisplayName("tier maskers")
class TierMaskerTest {

    private static final List<TierValueMasker> ALL = List.of(
            new CredentialMasker(), new VendorKeyMasker(), new PersonalDataMasker(),
            new FinancialMasker(), new NetworkMasker());

    static Stream<TierValueMasker> maskers() {
        return ALL.stream();
    }

    @Test
    @DisplayName("there is one masker per tier, and no tier without one")
    void everyTierHasAMasker() {
        assertThat(ALL).map(TierValueMasker::tier)
                .containsExactlyInAnyOrder(MaskTier.values());
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("maskers")
    @DisplayName("carries every pattern its tier declares")
    void carriesItsTiersPatterns(TierValueMasker masker) {
        assertThat(masker.patternCount())
                .isEqualTo(MaskingPatterns.of(masker.tier()).size())
                .isPositive();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("maskers")
    @DisplayName("is constructible with no arguments, which is what logback needs")
    void hasANoArgConstructor(TierValueMasker masker) throws Exception {
        // <valueMasker class="..."/> instantiates reflectively. A constructor that grew an
        // argument would fail only at configuration time, in somebody else's application.
        assertThat(masker.getClass().getDeclaredConstructor().newInstance())
                .isInstanceOf(ValueMasker.class);
    }

    @Test
    @DisplayName("returns null when nothing matched, so the value is left alone")
    void returnsNullWhenNothingMatches() {
        // The encoder's contract: null means "not masked". Returning the unchanged value
        // instead would work by accident here and misbehave for non-string values.
        assertThat(new CredentialMasker().mask(null, "rows=1 in 12ms")).isNull();
    }

    @Test
    @DisplayName("returns the rewritten value when a pattern matched")
    void returnsTheMaskedValue() {
        Object masked = new PersonalDataMasker().mask(null, "user someone@example.com");

        assertThat(masked).isNotNull();
        assertThat(masked.toString())
                .contains(MaskingPatterns.EMAIL_MASK)
                .doesNotContain("someone@example.com");
    }

    @Test
    @DisplayName("two secrets of different kinds in one value are both removed")
    void chainsPatternsWithinATier() {
        // Each pattern sees the previous one's output, which is what makes a line
        // carrying both an address and a phone number come out clean rather than half
        // cleaned.
        Object masked = new PersonalDataMasker()
                .mask(null, "someone@example.com called +393331234567");

        assertThat(masked.toString())
                .doesNotContain("someone@example.com")
                .doesNotContain("+393331234567")
                .contains(MaskingPatterns.EMAIL_MASK)
                .contains(MaskingPatterns.PHONE_MASK);
    }

    @Test
    @DisplayName("a non-string value passes through untouched")
    void ignoresNonStrings() {
        assertThat(new CredentialMasker().mask(null, 42)).isNull();
        assertThat(new CredentialMasker().mask(null, null)).isNull();
    }

    @Test
    @DisplayName("the field-name masker is a FieldMasker with a no-arg constructor")
    void fieldNameMaskerIsUsableFromXml() throws Exception {
        assertThat(SensitiveFieldNameMasker.class.getDeclaredConstructor().newInstance())
                .isInstanceOf(FieldMasker.class);
    }

    @Test
    @DisplayName("every declared rule is a valid regex with a non-blank name and mask")
    void everyRuleIsWellFormed() {
        for (MaskTier tier : MaskTier.values()) {
            assertThat(MaskingPatterns.of(tier)).isNotEmpty();
            for (MaskingPatterns.Rule rule : MaskingPatterns.of(tier)) {
                assertThat(rule.name()).isNotBlank();
                assertThat(rule.mask()).isNotBlank();
                // Compiles here rather than failing inside the encoder at first use.
                Pattern.compile(rule.regex());
            }
        }
    }

    @Test
    @DisplayName("the documented defaults are the three that are safe to enable blind")
    void defaultTiersAreTheSafeThree() {
        assertThat(MaskingPatterns.DEFAULT_TIERS)
                .containsExactly(MaskTier.CREDENTIALS, MaskTier.VENDOR_KEYS, MaskTier.PERSONAL)
                .doesNotContain(MaskTier.FINANCIAL, MaskTier.NETWORK);
    }

    @Test
    @DisplayName("the shipped appender enables exactly the default tiers")
    void shippedAppenderMatchesTheDocumentedDefaults() throws Exception {
        // The README promises the include gives you the defaults. Nothing but this test
        // links the promise to the file.
        String xml = new String(getClass()
                .getResourceAsStream("/io/github/klaus10/logmask/masking-included.xml")
                .readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
        String appender = xml.substring(xml.indexOf("<included>"));

        for (MaskTier tier : MaskingPatterns.DEFAULT_TIERS) {
            assertThat(maskerClassFor(tier))
                    .as("%s is a default tier and must be in the shipped appender", tier)
                    .matches(name -> appender.contains("<valueMasker class=\"" + name + "\"/>"));
        }
        assertThat(appender)
                .doesNotContain("<valueMasker class=\"io.github.klaus10.logmask.FinancialMasker\"/>")
                .doesNotContain("<valueMasker class=\"io.github.klaus10.logmask.NetworkMasker\"/>")
                .contains("io.github.klaus10.logmask.SensitiveFieldNameMasker");
    }

    private String maskerClassFor(MaskTier tier) {
        return ALL.stream().filter(m -> m.tier() == tier).findFirst().orElseThrow()
                .getClass().getName();
    }

    @Test
    @DisplayName("no tier is silently empty")
    void noTierIsEmpty() {
        assertThat(Arrays.stream(MaskTier.values()).map(MaskingPatterns::of).toList())
                .allSatisfy(rules -> assertThat(rules).isNotEmpty());
    }
}
