package io.github.klaus10.logmask;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Why the patterns live in Java rather than in an includable XML fragment.
 *
 * <p>The obvious way to make a large pattern set composable is to ship one fragment per
 * tier and let a project pull in the ones it wants:
 *
 * <pre>{@code
 * <jsonGeneratorDecorator class="...MaskingJsonGeneratorDecorator">
 *     <include resource="patterns/credentials.xml"/>
 * </jsonGeneratorDecorator>
 * }</pre>
 *
 * <p>It does not work. Logback resolves the include, finds no rule for its contents in
 * that position, and applies nothing. No exception, no error status, a configuration that
 * starts cleanly - and masking that silently does nothing. Exactly the failure this
 * library exists to make visible, reproduced by the library's own first design.
 *
 * <p>This test is a characterisation of that behaviour, not of our code. If a future
 * logback makes nested includes work, it goes red, and the fragment-per-tier layout
 * becomes available again.
 */
@DisplayName("nested <include> inside a decorator")
class NestedIncludeIsSilentlyIgnoredTest {

    @Test
    @DisplayName("loads without complaint and masks nothing")
    void isSilentlyIgnored() {
        LogbackConfigProbe probe =
                LogbackConfigProbe.forConfig("/nested-include-logback.xml", "NESTED");

        String line = probe.encode("code SECRET-1234 here");

        assertThat(line)
                .as("if this now masks, nested includes work and the design can be revisited")
                .contains("SECRET-1234")
                .doesNotContain("[WOULD_BE_REDACTED]");
    }

    @Test
    @DisplayName("the equivalent config through this library does mask")
    void theSupportedLayoutWorks() {
        // The contrast is the point: same intent, one layout silently does nothing and
        // the other is exercised by every other test in this suite.
        LogbackConfigProbe supported =
                LogbackConfigProbe.forConfig("/test-logback.xml", "MASKED_JSON");

        assertThat(supported.encode("mail someone@example.com"))
                .contains(MaskingPatterns.EMAIL_MASK);
    }
}
