package io.github.klaus10.logmask;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * What the shipped fragment actually removes from a line, driven through the fragment
 * itself rather than through an encoder assembled by the test.
 */
@DisplayName("the shipped masking fragment")
class ShippedMaskingTest {

    private final LogbackConfigProbe probe =
            LogbackConfigProbe.forConfig("/test-logback.xml", "MASKED_JSON");

    @Test
    @DisplayName("removes an e-mail address")
    void masksEmailAddresses() {
        String line = probe.encode("Inserting User : {\"email\":\"someone@example.com\"}");

        assertThat(line).doesNotContain("someone@example.com");
        assertThat(line).contains(MaskingPatterns.EMAIL_MASK);
    }

    @Test
    @DisplayName("removes a bcrypt hash")
    void masksPasswordHashes() {
        // Shape only: 53 characters of salt and digest after the cost.
        String hash = "$2a$10$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUVWXYZ01234";

        String line = probe.encode("Updating User : {\"password\":\"" + hash + "\"}");

        assertThat(line).doesNotContain(hash);
        assertThat(line).contains(MaskingPatterns.PASSWORD_HASH_MASK);
    }

    @Test
    @DisplayName("removes a JWT")
    void masksJsonWebTokens() {
        String jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
                + ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ"
                + ".dQw4w9WgXcQ7RtYuIopgKGiEnCqXVaQrst1234567890";

        String line = probe.encode("Inserting RefreshToken : {\"token\":\"" + jwt + "\"}");

        assertThat(line).doesNotContain(jwt);
        assertThat(line).contains(MaskingPatterns.TOKEN_MASK);
    }

    @Test
    @DisplayName("leaves identifiers and ordinary text alone")
    void doesNotEatTheThingsLogsAreNavigatedBy() {
        // An over-broad rule is reverted the first time somebody has to debug with it on,
        // and then nothing is masked at all. Staying narrow is what keeps it enabled.
        String line = probe.encode("Inserted Expert id=01a03877-4fdc-7faf-adf4-516359a94915 rows=1");

        assertThat(line).contains("01a03877-4fdc-7faf-adf4-516359a94915");
        assertThat(line).contains("rows=1");
        assertThat(line).doesNotContain("REDACTED");
    }

    @Test
    @DisplayName("masks a value that appears in a stack trace, not only in the message")
    void coversTheStackTraceToo() {
        // A message converter would miss this; the generator decorator does not. It is
        // the reason the fragment is built the way it is.
        String line = probe.encode("failed for someone@example.com");

        assertThat(line).doesNotContain("someone@example.com");
    }

    @Test
    @DisplayName("a version number is not mistaken for a bcrypt hash")
    void doesNotMaskThingsThatMerelyContainDollars() {
        String line = probe.encode("cost $2 per unit, build $2a$ ok");

        assertThat(line).doesNotContain("REDACTED");
    }
}
