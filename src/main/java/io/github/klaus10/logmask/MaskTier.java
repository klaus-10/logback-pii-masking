package io.github.klaus10.logmask;

/**
 * A group of masking patterns that can be switched on independently.
 *
 * <p>Tiers exist because value masking is not free and not risk-free. Every pattern in an
 * enabled tier is evaluated against every string value of every log line, and a pattern
 * broad enough to catch one more secret is usually also broad enough to eat something an
 * operator needs. Enable what your application actually handles.
 */
public enum MaskTier {

    /**
     * Secrets that are unambiguous wherever they appear: tokens, password hashes, private
     * keys, credentials embedded in URLs and connection strings.
     *
     * <p>On by default. These shapes do not occur by accident.
     */
    CREDENTIALS,

    /**
     * Provider-issued API keys with a documented prefix - AWS, GitHub, GitLab, Stripe,
     * Google, Slack, SendGrid, Twilio, npm, PyPI, Mailgun, Grafana, Telegram, and the
     * {@code sk-} family used by OpenAI and Anthropic.
     *
     * <p>On by default. Each is anchored to its issuer's prefix, so the false-positive
     * risk is close to zero and the payoff - a key pasted into a log line or an error
     * message - is high.
     */
    VENDOR_KEYS,

    /**
     * Payment card numbers and IBANs.
     *
     * <p>Off by default: if you do not handle card data, these patterns cost you CPU on
     * every line for nothing. Card matching is anchored to issuer prefixes but cannot
     * check the Luhn digit, so a 16-digit identifier beginning with a 4 will be masked.
     */
    FINANCIAL,

    /**
     * Directly identifying personal data with a recognisable structure: e-mail addresses,
     * E.164 phone numbers, US Social Security numbers, Italian codice fiscale.
     *
     * <p>On by default. Note how short this list is - it is the honest boundary of what a
     * regex can do. Names, addresses, dates of birth and free-text notes have no structure
     * to match and are not covered by anything here.
     */
    PERSONAL,

    /**
     * IP addresses and MAC addresses.
     *
     * <p>Off by default, and think before enabling it. These are usually the first thing
     * somebody needs when reading logs during an incident, and a team that cannot
     * correlate a request to a source address tends to switch masking off altogether -
     * which loses every other tier as well. Enable it only if your threat model or your
     * regulator actually requires it.
     */
    NETWORK
}
