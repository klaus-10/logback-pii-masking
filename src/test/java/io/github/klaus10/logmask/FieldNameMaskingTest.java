package io.github.klaus10.logmask;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Masking by field name, which is the cheap mechanism and the one with no false
 * positives: a field called {@code password} is redacted because of its name, without any
 * pattern having to recognise what is inside it.
 *
 * <p>Upstream is explicit that matching by value costs considerably more than matching by
 * path, so anything that can be caught by name should be.
 */
@DisplayName("field-name masking")
class FieldNameMaskingTest {

    private final LogbackConfigProbe probe =
            LogbackConfigProbe.forConfig("/test-logback.xml", "MASKED_JSON");

    @Test
    @DisplayName("a value no pattern would recognise is still masked by its field name")
    void masksByNameWhatNoPatternWouldCatch() {
        // "hunter2" matches nothing in MaskingPatterns - it has no structure at all. The
        // field name is the only thing that can save it, which is the argument for the
        // mechanism.
        String line = probe.encode("login", java.util.Map.of("password", "hunter2"));

        assertThat(line).doesNotContain("hunter2");
        assertThat(line).contains("REDACTED");
    }

    @Test
    @DisplayName("an unrelated field is untouched")
    void leavesOtherFieldsAlone() {
        String line = probe.encode("login", java.util.Map.of("username", "klaus"));

        assertThat(line).contains("klaus");
        assertThat(line).doesNotContain("REDACTED");
    }

    @Test
    @DisplayName("it is opt-in: a config that omits the masker does not get it")
    void isOptional() {
        // credentials-only-logback.xml lists CredentialMasker and nothing else, which is
        // the composition the whole design exists to allow.
        LogbackConfigProbe noFieldNames =
                LogbackConfigProbe.forConfig("/credentials-only-logback.xml", "CREDS_ONLY");

        assertThat(noFieldNames.encode("login", java.util.Map.of("password", "hunter2")))
                .contains("hunter2");
    }

    @Test
    @DisplayName("a custom name list and mask can be supplied")
    void acceptsItsOwnFieldNames() {
        var masker = new SensitiveFieldNameMasker(java.util.List.of("patientId"), "[GONE]");

        assertThat(masker).isNotNull();
    }

    @Test
    @DisplayName("the list covers the names that actually leak")
    void coversTheUsualSuspects() {
        assertThat(MaskingPatterns.COMMON_SENSITIVE_FIELD_NAMES)
                .contains("password", "token", "accessToken", "refreshToken",
                        "apiKey", "authorization", "secret", "privateKey",
                        "cvv", "ssn", "dateOfBirth")
                .doesNotHaveDuplicates();
    }
}
