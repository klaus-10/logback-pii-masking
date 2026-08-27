package io.github.klaus10.logmask;

/**
 * The value patterns the shipped masking configuration redacts.
 *
 * <p>Held here as constants so they can be asserted on, reused in a hand-written
 * configuration, or checked against a sample line without parsing XML. The XML fragment
 * in {@code masking-included.xml} carries the same expressions; {@code
 * ShippedConfigMatchesPatternsTest} fails if the two drift apart.
 *
 * <p>These are a backstop, not a control. They catch the three shapes that leak most
 * often when something logs an object whole, and they cannot catch a name, an address, a
 * date of birth or a medical note. Do not hand personal data to a log statement and rely
 * on this to remove it.
 */
public final class MaskingPatterns {

    /**
     * An e-mail address.
     *
     * <p>Deliberately not RFC 5322. That grammar permits quoted local parts and comments,
     * and a regex for it is both unreadable and slow enough to matter on a hot logging
     * path. This matches what appears in practice.
     */
    public static final String EMAIL = "\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\b";

    /**
     * A bcrypt hash: {@code $2a$}, {@code $2b$} or {@code $2y$}, a two-digit cost, then
     * exactly 53 characters of radix-64 salt and digest.
     *
     * <p>The length is fixed by the format, so it is spelled out rather than left open:
     * an open-ended run would also swallow the surrounding text of a line that merely
     * mentions a hash.
     */
    public static final String BCRYPT_HASH = "\\$2[aby]\\$\\d{2}\\$[./A-Za-z0-9]{53}";

    /**
     * Anything shaped like a JWT: three base64url segments, the first starting {@code eyJ}
     * because a JSON header always starts with an open brace followed by a quote.
     *
     * <p>Matches access and refresh tokens alike. A refresh token in a log is the more
     * serious of the two - it is usually long-lived, and anyone who can read the logs can
     * present it until it expires.
     */
    public static final String JWT = "eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{8,}";

    public static final String EMAIL_MASK = "[EMAIL_REDACTED]";
    public static final String BCRYPT_HASH_MASK = "[PASSWORD_HASH_REDACTED]";
    public static final String JWT_MASK = "[TOKEN_REDACTED]";

    private MaskingPatterns() {
    }
}
