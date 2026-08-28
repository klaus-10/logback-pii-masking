package io.github.klaus10.logmask;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * One positive sample per rule, driven through the real configuration.
 *
 * <p>Two failure modes this catches. A regex that can never match anything - a mistyped
 * character class, an escape that means one thing in Java and another in the source it
 * was copied from - is otherwise invisible: the build stays green and the tier simply
 * does nothing. And a rule added to {@link MaskingPatterns} but left out of a tier's list
 * is equally silent.
 *
 * <p>{@link #everyRuleHasASample()} makes the second impossible to forget: the map below
 * is the only place samples live, so a new rule without one fails the build.
 */
@DisplayName("every masking rule fires")
class PatternCoverageTest {

    private static final Map<String, String> SAMPLES = new LinkedHashMap<>();

    static {
        SAMPLES.put("jwt", "token eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
                + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0.dQw4w9WgXcQ7RtYuIopgKGiEnCqXVaQrst123456");
        SAMPLES.put("bcrypt",
                "hash $2a$10$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOPQRSTUVWXYZ01234");
        SAMPLES.put("modular-crypt-hash",
                "hash $argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$RdescudvJCsgt3ubbdWRWJTmaaJObG");
        SAMPLES.put("pem-private-key",
                "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234\n-----END RSA PRIVATE KEY-----");
        SAMPLES.put("basic-auth", "header Basic YWRtaW46c3VwZXJzZWNyZXQxMjM0NQ==");
        SAMPLES.put("bearer-token", "header Bearer aB3dEfGhIjKlMnOpQrStUvWxYz01");
        SAMPLES.put("url-credentials",
                "connecting to postgres://appuser:hunter2@db.internal:5432/app");
        SAMPLES.put("connection-string-password", "jdbc url ?user=app&password=hunter2&ssl=true");
        SAMPLES.put("aws-access-key-id", "key AKIAIOSFODNN7EXAMPLE");
        SAMPLES.put("aws-presigned-signature", "url ...&X-Amz-Signature="
                + "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
        SAMPLES.put("github-token", "token ghp_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
        SAMPLES.put("github-fine-grained-pat",
                "token github_pat_11ABCDEFG0abcdefghijkl_MnOpQrStUvWxYz0123456789");
        SAMPLES.put("gitlab-token", "token glpat-AbCdEfGhIjKlMnOpQrSt");
        SAMPLES.put("grafana-cloud-token", "token glc_eyJvIjoiMTYwNTMwOCIsIm4iOiJzdGFjay0x");
        SAMPLES.put("slack-token",
                "token xoxb-123456789012-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx");
        SAMPLES.put("stripe-key", "key sk_live_51AbCdEfGhIjKlMnOpQrStUv");
        SAMPLES.put("stripe-webhook-secret", "secret whsec_AbCdEfGhIjKlMnOpQrStUvWxYz0123");
        SAMPLES.put("google-api-key", "key AIzaSyA1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q");
        SAMPLES.put("google-oauth-client-secret", "secret GOCSPX-AbCdEfGhIjKlMnOpQrStUv");
        SAMPLES.put("sendgrid-key",
                "key SG.AbCdEfGhIjKlMnOp.QrStUvWxYz0123456789AbCdEfGhIjKl");
        SAMPLES.put("twilio-sid", "sid AC0123456789abcdef0123456789abcdef");
        SAMPLES.put("sk-prefixed-api-key", "key sk-ant-api03AbCdEfGhIjKlMnOpQrStUv1");
        SAMPLES.put("npm-token", "token npm_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789");
        SAMPLES.put("pypi-token", "token pypi-AgEIcHlwaS5vcmcAbCdEfGh");
        SAMPLES.put("mailgun-key", "key key-0123456789abcdef0123456789abcdef");
        SAMPLES.put("telegram-bot-token", "token 123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawX");
        SAMPLES.put("card-number", "card 4532 0151 1283 0366");
        SAMPLES.put("amex-card-number", "card 3782 822463 10005");
        SAMPLES.put("iban", "iban IT60X0542811101000000123456");
        SAMPLES.put("email", "user someone@example.com signed in");
        SAMPLES.put("phone-e164", "called +393331234567 twice");
        SAMPLES.put("us-ssn", "ssn 123-45-6789 on file");
        SAMPLES.put("it-codice-fiscale", "cf RSSMRA85T10A562S verified");
        SAMPLES.put("ipv4", "from 203.0.113.42 in 12ms");
        SAMPLES.put("ipv6", "from 2001:0db8:85a3:0000:0000:8a2e:0370:7334");
        SAMPLES.put("mac-address", "nic 00:1B:44:11:3A:B7");
    }

    private final LogbackConfigProbe probe =
            LogbackConfigProbe.forConfig("/all-tiers-logback.xml", "ALL_TIERS");

    static Stream<Arguments> samples() {
        return SAMPLES.entrySet().stream().map(e -> Arguments.of(e.getKey(), e.getValue()));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("samples")
    @DisplayName("redacts its specimen")
    void ruleFires(String ruleName, String line) {
        assertThat(probe.encode(line))
                .as("rule '%s' produced no redaction", ruleName)
                .contains("REDACTED");
    }

    @Test
    @DisplayName("every rule in every tier has a sample")
    void everyRuleHasASample() {
        Set<String> declared = Arrays.stream(MaskTier.values())
                .flatMap(t -> MaskingPatterns.of(t).stream())
                .map(MaskingPatterns.Rule::name)
                .collect(Collectors.toSet());

        // Guards against the whole test passing vacuously if the tier map is ever empty.
        assertThat(declared).hasSizeGreaterThan(30);
        assertThat(SAMPLES.keySet())
                .as("a rule with no sample is a rule nothing proves works")
                .containsAll(declared);
        assertThat(declared)
                .as("a sample for a rule that no tier declares is dead weight")
                .containsAll(SAMPLES.keySet());
    }

    @Test
    @DisplayName("no rule name is duplicated across tiers")
    void ruleNamesAreUnique() {
        var all = Arrays.stream(MaskTier.values())
                .flatMap(t -> MaskingPatterns.of(t).stream())
                .map(MaskingPatterns.Rule::name)
                .toList();

        assertThat(all).doesNotHaveDuplicates();
    }
}
