package io.github.klaus10.logmask;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * Every value pattern this library can redact, grouped by {@link MaskTier}.
 *
 * <p>This class is the single source of truth. The decorator reads its patterns from here
 * rather than from XML, so there is no second copy to drift out of step - an earlier
 * design kept them in an includable XML fragment and needed a test whose only job was to
 * check the two still agreed.
 *
 * <h2>What this can and cannot do</h2>
 *
 * <p>Everything here is recognised by shape. That works for a token, a key, a hash or a
 * card number, because those have a structure nothing else shares. It does not work, and
 * will never work, for a person's name, a street address, a date of birth, a diagnosis or
 * a free-text note - they look exactly like ordinary prose, and a pattern loose enough to
 * catch them would redact the whole line.
 *
 * <p>So this is a backstop for the log statement somebody adds next year that hands an
 * object to {@code toString()}. It is not a substitute for not logging personal data.
 *
 * <h2>Cost</h2>
 *
 * <p>Each enabled pattern is evaluated against every string value of every log line. The
 * upstream documentation is explicit that masking by value is considerably more expensive
 * than masking by field path, which is why {@link #COMMON_SENSITIVE_FIELD_NAMES} exists
 * and is applied first: a field called {@code password} is masked by name, for free,
 * without any regex seeing it.
 */
public final class MaskingPatterns {

    /** A regular expression and the text that replaces what it matches. */
    public record Rule(String name, String regex, String mask) {
    }

    // ── masks ────────────────────────────────────────────────────────────────────────

    public static final String CREDENTIAL_MASK = "[CREDENTIAL_REDACTED]";
    public static final String TOKEN_MASK = "[TOKEN_REDACTED]";
    public static final String PASSWORD_HASH_MASK = "[PASSWORD_HASH_REDACTED]";
    public static final String KEY_MASK = "[API_KEY_REDACTED]";
    public static final String EMAIL_MASK = "[EMAIL_REDACTED]";
    public static final String PHONE_MASK = "[PHONE_REDACTED]";
    public static final String NATIONAL_ID_MASK = "[NATIONAL_ID_REDACTED]";
    public static final String CARD_MASK = "[CARD_REDACTED]";
    public static final String IBAN_MASK = "[IBAN_REDACTED]";
    public static final String ADDRESS_MASK = "[ADDRESS_REDACTED]";

    // ── individual patterns, exposed so they can be asserted on or reused ─────────────

    /** Three base64url segments; the first starts {@code eyJ} because a JSON header does. */
    public static final String JWT =
            "eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}";

    /** bcrypt: {@code $2a$}/{@code $2b$}/{@code $2y$}, two-digit cost, exactly 53 chars. */
    public static final String BCRYPT =
            "\\$2[aby]\\$\\d{2}\\$[./A-Za-z0-9]{53}";

    /**
     * The rest of the modular crypt format family: argon2, scrypt, PBKDF2, sha256- and
     * sha512-crypt, and the older md5-crypt. Deliberately separate from {@link #BCRYPT},
     * which can be matched exactly.
     */
    public static final String MODULAR_CRYPT_HASH =
            "\\$(?:argon2(?:id|i|d)|scrypt|pbkdf2(?:-sha\\d{3})?|s0|1|5|6|y)\\$[A-Za-z0-9+/.,=$-]{16,}";

    /** A PEM private key block, of any flavour, including the body. */
    public static final String PEM_PRIVATE_KEY =
            "-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\\s\\S]{0,8000}?-----END [A-Z0-9 ]*PRIVATE KEY-----";

    /**
     * The credential half of an HTTP Basic authorization header.
     *
     * <p>The lookahead requiring a digit is not decoration. Without it the pattern also
     * matches ordinary prose - "Basic authentication failed", "Basic configuration
     * loaded" - and a rule that redacts sentences gets switched off within a day.
     */
    public static final String BASIC_AUTH =
            "\\bBasic\\s+(?=[A-Za-z0-9+/=]*\\d)[A-Za-z0-9+/]{20,}={0,2}";

    /** An opaque bearer token. A JWT bearer is already covered by {@link #JWT}. */
    public static final String BEARER_TOKEN =
            "\\bBearer\\s+(?=[A-Za-z0-9._~+/=-]*\\d)[A-Za-z0-9._~+/-]{20,}={0,2}";

    /** {@code scheme://user:password@host} - the userinfo, not the whole URL. */
    public static final String URL_CREDENTIALS =
            "\\b([a-zA-Z][a-zA-Z0-9+.-]*://)[^\\s:@/]{1,128}:[^\\s:@/]{1,128}@";

    /** {@code password=...} in a JDBC URL, a DSN, a query string or a shell line. */
    public static final String CONNECTION_STRING_PASSWORD =
            "(?i)\\b(?:password|passwd|pwd)\\s*=\\s*[^\\s;&\"',}]{1,256}";

    public static final String AWS_ACCESS_KEY_ID =
            "\\b(?:AKIA|ASIA|ABIA|ACCA|AIDA|AGPA|AROA|ANPA|ANVA|APKA)[0-9A-Z]{16}\\b";
    public static final String AWS_PRESIGNED_SIGNATURE =
            "(?i)X-Amz-Signature=[0-9a-f]{64}";
    public static final String GITHUB_TOKEN =
            "\\bgh[pousr]_[A-Za-z0-9]{16,255}\\b";
    public static final String GITHUB_FINE_GRAINED_PAT =
            "\\bgithub_pat_[A-Za-z0-9_]{22,255}\\b";
    public static final String GITLAB_TOKEN =
            "\\bgl(?:pat|ptt|rt|soat|ft)-[A-Za-z0-9_-]{16,}\\b";
    public static final String GRAFANA_CLOUD_TOKEN =
            "\\bglc_[A-Za-z0-9+/=_-]{20,}";
    public static final String SLACK_TOKEN =
            "\\bxox[abprs]-[A-Za-z0-9-]{10,}\\b";
    public static final String STRIPE_KEY =
            "\\b[srp]k_(?:live|test)_[A-Za-z0-9]{10,}\\b";
    public static final String STRIPE_WEBHOOK_SECRET =
            "\\bwhsec_[A-Za-z0-9]{20,}\\b";
    public static final String GOOGLE_API_KEY =
            "\\bAIza[0-9A-Za-z_-]{35}\\b";
    public static final String GOOGLE_OAUTH_CLIENT_SECRET =
            "\\bGOCSPX-[A-Za-z0-9_-]{20,}\\b";
    public static final String SENDGRID_KEY =
            "\\bSG\\.[A-Za-z0-9_-]{16,}\\.[A-Za-z0-9_-]{16,}\\b";
    /** Twilio account SID and API key SID, both 32 hex characters after the prefix. */
    public static final String TWILIO_SID =
            "\\b(?:AC|SK)[0-9a-fA-F]{32}\\b";
    /**
     * The {@code sk-} family: OpenAI, Anthropic, and several others that copied it.
     *
     * <p>Requires a digit somewhere in the tail, because {@code [A-Za-z0-9_-]} also
     * describes a kebab-case identifier: without the lookahead, a service named
     * {@code sk-scheduler-integration-test} is redacted from every line it appears in.
     */
    public static final String SK_PREFIXED_API_KEY =
            "\\bsk-(?:ant-|proj-|live-)?(?=[A-Za-z0-9_-]*\\d)[A-Za-z0-9_-]{20,}\\b";
    public static final String NPM_TOKEN =
            "\\bnpm_[A-Za-z0-9]{36}\\b";
    public static final String PYPI_TOKEN =
            "\\bpypi-[A-Za-z0-9_-]{16,}\\b";
    public static final String MAILGUN_KEY =
            "\\bkey-[0-9a-f]{32}\\b";
    public static final String TELEGRAM_BOT_TOKEN =
            "\\b\\d{8,10}:[A-Za-z0-9_-]{35}\\b";

    /**
     * Visa, Mastercard, Discover and the 16-digit issuers, with optional space or hyphen
     * grouping. Anchored to issuer prefixes rather than matching any run of digits.
     *
     * <p>A regex cannot verify the Luhn check digit, so a 16-digit identifier that happens
     * to start with a 4 will be masked. If your domain has such identifiers, leave
     * {@link MaskTier#FINANCIAL} off.
     */
    public static final String CARD_NUMBER =
            "\\b(?:4\\d{3}|5[1-5]\\d{2}|2(?:2[2-9]\\d|[3-6]\\d{2}|7[01]\\d|720)|6(?:011|5\\d{2}))"
                    + "[ -]?\\d{4}[ -]?\\d{4}[ -]?\\d{4}\\b";

    /** American Express: 15 digits in 4-6-5 grouping. */
    public static final String AMEX_CARD_NUMBER =
            "\\b3[47]\\d{2}[ -]?\\d{6}[ -]?\\d{5}\\b";

    /** Country code, check digits, then 11 to 30 alphanumerics, optionally in groups of four. */
    public static final String IBAN =
            "\\b[A-Z]{2}\\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,3})?\\b";

    /**
     * An e-mail address.
     *
     * <p>Deliberately not RFC 5322. That grammar allows quoted local parts and comments,
     * and a regex for it is both unreadable and slow enough to matter on a logging path.
     */
    public static final String EMAIL =
            "\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\b";

    /** E.164: a leading plus, then 8 to 15 digits. Requires the plus, to stay narrow. */
    public static final String PHONE_E164 =
            "\\+[1-9]\\d{7,14}\\b";

    /** US Social Security number, hyphenated, excluding the ranges that are never issued. */
    public static final String US_SSN =
            "\\b(?!000|666|9\\d\\d)\\d{3}-(?!00)\\d{2}-(?!0000)\\d{4}\\b";

    /** Italian codice fiscale: 6 letters, 2 digits, month letter, and so on. */
    public static final String IT_CODICE_FISCALE =
            "\\b[A-Z]{6}\\d{2}[ABCDEHLMPRST]\\d{2}[A-Z]\\d{3}[A-Z]\\b";

    public static final String IPV4 =
            "\\b(?:(?:25[0-5]|2[0-4]\\d|1\\d{2}|[1-9]?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1\\d{2}|[1-9]?\\d)\\b";
    public static final String IPV6 =
            "\\b(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}\\b";
    public static final String MAC_ADDRESS =
            "\\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\\b";

    /**
     * Field names masked by path rather than by value.
     *
     * <p>Applied to any field with one of these names, at any depth. This is the cheap
     * mechanism and the one with no false positives at all: a field called
     * {@code password} is masked because of its name, without any pattern having to
     * recognise its contents. Prefer naming a field here over writing a pattern for what
     * it holds.
     */
    public static final List<String> COMMON_SENSITIVE_FIELD_NAMES = List.of(
            "password", "passwd", "pwd", "newPassword", "oldPassword", "currentPassword",
            "passwordHash", "password_hash",
            "secret", "clientSecret", "client_secret", "apiSecret", "api_secret",
            "token", "accessToken", "access_token", "refreshToken", "refresh_token",
            "idToken", "id_token", "resetToken", "reset_token", "verificationToken",
            "apiKey", "api_key", "apikey", "privateKey", "private_key",
            "authorization", "Authorization", "authToken", "credential", "credentials",
            "sessionId", "session_id", "cookie", "Cookie", "setCookie", "set-cookie",
            "otp", "otpCode", "pin", "cvv", "cvc",
            "cardNumber", "card_number", "pan", "iban",
            "ssn", "socialSecurityNumber", "taxId", "tax_id", "codiceFiscale",
            "dateOfBirth", "date_of_birth", "dob");

    // ── tier membership ──────────────────────────────────────────────────────────────

    private static final Map<MaskTier, List<Rule>> BY_TIER = new EnumMap<>(MaskTier.class);

    static {
        BY_TIER.put(MaskTier.CREDENTIALS, List.of(
                new Rule("jwt", JWT, TOKEN_MASK),
                new Rule("bcrypt", BCRYPT, PASSWORD_HASH_MASK),
                new Rule("modular-crypt-hash", MODULAR_CRYPT_HASH, PASSWORD_HASH_MASK),
                new Rule("pem-private-key", PEM_PRIVATE_KEY, CREDENTIAL_MASK),
                new Rule("basic-auth", BASIC_AUTH, CREDENTIAL_MASK),
                new Rule("bearer-token", BEARER_TOKEN, TOKEN_MASK),
                // $1 keeps the scheme, so the line still says which system was reached.
                new Rule("url-credentials", URL_CREDENTIALS, "$1" + CREDENTIAL_MASK + "@"),
                new Rule("connection-string-password", CONNECTION_STRING_PASSWORD,
                        "password=" + CREDENTIAL_MASK)));

        BY_TIER.put(MaskTier.VENDOR_KEYS, List.of(
                new Rule("aws-access-key-id", AWS_ACCESS_KEY_ID, KEY_MASK),
                new Rule("aws-presigned-signature", AWS_PRESIGNED_SIGNATURE,
                        "X-Amz-Signature=" + KEY_MASK),
                new Rule("github-token", GITHUB_TOKEN, KEY_MASK),
                new Rule("github-fine-grained-pat", GITHUB_FINE_GRAINED_PAT, KEY_MASK),
                new Rule("gitlab-token", GITLAB_TOKEN, KEY_MASK),
                new Rule("grafana-cloud-token", GRAFANA_CLOUD_TOKEN, KEY_MASK),
                new Rule("slack-token", SLACK_TOKEN, KEY_MASK),
                new Rule("stripe-key", STRIPE_KEY, KEY_MASK),
                new Rule("stripe-webhook-secret", STRIPE_WEBHOOK_SECRET, KEY_MASK),
                new Rule("google-api-key", GOOGLE_API_KEY, KEY_MASK),
                new Rule("google-oauth-client-secret", GOOGLE_OAUTH_CLIENT_SECRET, KEY_MASK),
                new Rule("sendgrid-key", SENDGRID_KEY, KEY_MASK),
                new Rule("twilio-sid", TWILIO_SID, KEY_MASK),
                new Rule("sk-prefixed-api-key", SK_PREFIXED_API_KEY, KEY_MASK),
                new Rule("npm-token", NPM_TOKEN, KEY_MASK),
                new Rule("pypi-token", PYPI_TOKEN, KEY_MASK),
                new Rule("mailgun-key", MAILGUN_KEY, KEY_MASK),
                new Rule("telegram-bot-token", TELEGRAM_BOT_TOKEN, KEY_MASK)));

        BY_TIER.put(MaskTier.FINANCIAL, List.of(
                new Rule("card-number", CARD_NUMBER, CARD_MASK),
                new Rule("amex-card-number", AMEX_CARD_NUMBER, CARD_MASK),
                new Rule("iban", IBAN, IBAN_MASK)));

        BY_TIER.put(MaskTier.PERSONAL, List.of(
                new Rule("email", EMAIL, EMAIL_MASK),
                new Rule("phone-e164", PHONE_E164, PHONE_MASK),
                new Rule("us-ssn", US_SSN, NATIONAL_ID_MASK),
                new Rule("it-codice-fiscale", IT_CODICE_FISCALE, NATIONAL_ID_MASK)));

        BY_TIER.put(MaskTier.NETWORK, List.of(
                new Rule("ipv4", IPV4, ADDRESS_MASK),
                new Rule("ipv6", IPV6, ADDRESS_MASK),
                new Rule("mac-address", MAC_ADDRESS, ADDRESS_MASK)));
    }

    /** The tiers enabled when a configuration names none. */
    public static final List<MaskTier> DEFAULT_TIERS =
            List.of(MaskTier.CREDENTIALS, MaskTier.VENDOR_KEYS, MaskTier.PERSONAL);

    public static List<Rule> of(MaskTier tier) {
        return BY_TIER.get(tier);
    }

    /**
     * The rules for several tiers, in the order the tiers are given.
     *
     * <p>Order is not incidental. Masking rewrites the value as it goes, so a rule that
     * fires first removes the text a later rule would have matched - which is why the
     * narrow, structurally certain rules come before the broad ones.
     */
    public static List<Rule> of(List<MaskTier> tiers) {
        List<Rule> rules = new ArrayList<>();
        for (MaskTier tier : tiers) {
            rules.addAll(BY_TIER.get(tier));
        }
        return List.copyOf(rules);
    }

    private MaskingPatterns() {
    }
}
