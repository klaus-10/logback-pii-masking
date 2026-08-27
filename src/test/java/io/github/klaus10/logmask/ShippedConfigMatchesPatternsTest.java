package io.github.klaus10.logmask;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The constants and the XML must not drift.
 *
 * <p>{@link MaskingPatterns} is what a reader checks and what other code reuses; the XML
 * is what actually runs. Nothing links them but this test, so without it a tightened
 * constant would silently leave the shipped fragment as it was.
 */
@DisplayName("MaskingPatterns matches the shipped XML")
class ShippedConfigMatchesPatternsTest {

    private String fragment() throws Exception {
        try (InputStream in = getClass()
                .getResourceAsStream("/io/github/klaus10/logmask/masking-included.xml")) {
            assertThat(in).as("the fragment must be on the classpath").isNotNull();
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    @Test
    @DisplayName("every pattern constant appears in the fragment")
    void patternsAreTheSame() throws Exception {
        String xml = fragment();

        assertThat(xml).contains(MaskingPatterns.EMAIL);
        assertThat(xml).contains(MaskingPatterns.BCRYPT_HASH);
        assertThat(xml).contains(MaskingPatterns.JWT);
    }

    @Test
    @DisplayName("every mask constant appears in the fragment")
    void masksAreTheSame() throws Exception {
        String xml = fragment();

        assertThat(xml).contains(MaskingPatterns.EMAIL_MASK);
        assertThat(xml).contains(MaskingPatterns.BCRYPT_HASH_MASK);
        assertThat(xml).contains(MaskingPatterns.JWT_MASK);
    }
}
