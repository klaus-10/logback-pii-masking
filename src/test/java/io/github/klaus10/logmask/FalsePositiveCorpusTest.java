package io.github.klaus10.logmask;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Ordinary log lines that must come out unchanged, with every tier enabled.
 *
 * <p>This is the test that decides whether a large pattern set is usable. A rule broad
 * enough to catch one more secret is usually also broad enough to eat something an
 * operator needs, and the outcome of that is never a careful narrowing - it is somebody
 * turning masking off during an incident and never turning it back on. At which point
 * every other pattern is lost too.
 *
 * <p>So: adding a pattern means adding the lines it must not touch. If a real secret and
 * an ordinary identifier cannot be told apart by shape, the pattern does not belong here
 * at all - mask that field by name instead.
 */
@DisplayName("false positives, all tiers enabled")
class FalsePositiveCorpusTest {

    private final LogbackConfigProbe probe =
            LogbackConfigProbe.forConfig("/all-tiers-logback.xml", "ALL_TIERS");

    @ParameterizedTest(name = "[{index}] {0}")
    @ValueSource(strings = {
            // Identifiers. The logs are navigated by these; losing them is losing the logs.
            "Inserted Expert id=01a03877-4fdc-7faf-adf4-516359a94915 rows=1",
            "trace_id=4bf92f3577b34da6a3ce929d0e0e4736 span_id=00f067aa0ba902b7",
            "correlation id 7f3a9c2e-1b4d-4e8a-9f2c-6d5e4a3b2c1d",

            // Timestamps and durations, including the offset that looks like a phone number.
            "completed at 2026-08-28T07:57:04.523+02:00 in 154ms",
            "scheduler started 06:00:00.001, finished 06:00:00.154",

            // Versions, builds and commits.
            "deployed backend 1.8.19 from commit a22df9bd8e4c1f0a9b3d2e5f6a7b8c9d0e1f2a3b",
            "gradle 8.12, java 21.0.5, spring boot 3.4.1",

            // Ordinary prose that begins with the words two patterns key on.
            "Basic authentication failed: no credentials presented",
            "Basic configuration validated successfully for all modules",
            "Bearer authentication is required for this endpoint",
            "password reset requested; no token generated yet",

            // Kebab-case names that begin like an API key prefix.
            "sk-scheduler-integration-test finished with 0 failures",
            "service key-rotation-policy-check passed",

            // Numbers that are not cards, hashes or national identifiers.
            "port 5433, pool size 10, 4 connections idle",
            "HTTP 404 in 27ms, retried 3 times, backoff 1500ms",

            // Java shapes.
            "com.example.order.OrderQueryService.findById(OrderQueryService.java:42)",
            "Caused by: java.lang.IllegalStateException: order already invoiced",

            // SQL and paths.
            "SELECT payload ->> 'consumerId' FROM document WHERE id = ?",
            "reading /var/lib/app/config/application-prod.properties",
    })
    @DisplayName("survives untouched")
    void isNotMasked(String line) {
        assertThat(probe.encode(line))
                .as("this line contains nothing sensitive and must pass through")
                .doesNotContain("REDACTED");
    }

    @ParameterizedTest(name = "[{index}] {0}")
    @ValueSource(strings = {
            "processed 4532015112830366 events",
            "batch 4111111111111111 dispatched",
    })
    @DisplayName("a 16-digit identifier is left alone when FINANCIAL is off")
    void longIdentifiersSurviveAtDefaultTiers(String line) {
        // The honest limit of card matching: a regex cannot check the Luhn digit, so a
        // 16-digit domain identifier beginning with 4 is indistinguishable from a Visa
        // number. That is precisely why FINANCIAL is opt-in rather than on by default.
        LogbackConfigProbe defaults =
                LogbackConfigProbe.forConfig("/test-logback.xml", "MASKED_JSON");

        assertThat(defaults.encode(line)).doesNotContain("REDACTED");
    }

    @ParameterizedTest(name = "[{index}] {0}")
    @ValueSource(strings = {
            "processed 4532015112830366 events",
            "batch 4111111111111111 dispatched",
    })
    @DisplayName("but the same identifier is masked once FINANCIAL is on")
    void longIdentifiersAreMaskedWithFinancialEnabled(String line) {
        // Documented rather than fixed. A regex cannot check a Luhn digit, so this is the
        // real cost of the tier, and somebody enabling it should meet that cost in a test
        // rather than in production.
        assertThat(probe.encode(line)).contains("REDACTED");
    }
}
