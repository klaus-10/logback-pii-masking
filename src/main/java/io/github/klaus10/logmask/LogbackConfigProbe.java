package io.github.klaus10.logmask;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.LoggerContext;
import ch.qos.logback.classic.joran.JoranConfigurator;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.classic.spi.LoggingEvent;
import ch.qos.logback.core.OutputStreamAppender;
import ch.qos.logback.core.encoder.Encoder;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Objects;

/**
 * Encodes a log event through an appender defined in your real logback configuration.
 *
 * <p>Write the test against the file you ship, not against an encoder the test builds.
 * The distinction is the entire point. A logging control is configuration, and logback
 * does not fail on configuration it does not understand - it writes a line to its own
 * status output and carries on. A misspelled or non-existent property therefore produces
 * a config that starts cleanly, logs normally, and masks nothing:
 *
 * <pre>
 * Ignoring unknown property [messageConverter] in [net.logstash.logback.encoder.LogstashEncoder]
 * </pre>
 *
 * <p>A test that constructs its own {@code MaskingJsonGeneratorDecorator} passes in that
 * situation, every time, for as long as it exists.
 *
 * <p>Under Spring Boot the file also contains {@code <springProfile>} and {@code
 * <springProperty>}, which plain Joran does not understand: it skips their bodies, so
 * appenders nested inside a profile are never attached and the probe finds nothing. See
 * {@link #forSpringBootConfig(String, String)}, which strips those two elements and
 * leaves everything else - including the encoder under test - untouched.
 *
 * <pre>{@code
 * LogbackConfigProbe probe =
 *         LogbackConfigProbe.forSpringBootConfig("/logback-spring.xml", "CONSOLE_JSON");
 *
 * assertThat(probe.encode("user someone@example.com signed in"))
 *         .doesNotContain("someone@example.com");
 * }</pre>
 */
public final class LogbackConfigProbe {

    private final LoggerContext context;
    private final Encoder<ILoggingEvent> encoder;

    private LogbackConfigProbe(LoggerContext context, Encoder<ILoggingEvent> encoder) {
        this.context = context;
        this.encoder = encoder;
    }

    /**
     * Loads a plain logback configuration and takes the encoder of the named appender.
     *
     * @param classpathResource e.g. {@code "/logback.xml"}
     * @param appenderName      the appender whose encoder produces the shipped line
     */
    public static LogbackConfigProbe forConfig(String classpathResource, String appenderName) {
        return of(read(classpathResource), appenderName);
    }

    /**
     * As {@link #forConfig}, having first removed the elements only Spring's configurator
     * understands.
     *
     * <p>{@code <springProperty/>} is dropped; the {@code <springProfile>} tags are
     * removed but their contents kept, which attaches every appender regardless of
     * profile. That is what makes the production appender reachable from a test with no
     * Spring context.
     */
    public static LogbackConfigProbe forSpringBootConfig(String classpathResource, String appenderName) {
        return of(withoutSpringElements(read(classpathResource)), appenderName);
    }

    /**
     * Rewrites an appender reference before the configuration is loaded.
     *
     * <p>For the case where the appender you want is nested inside a wrapping appender -
     * an OpenTelemetry MDC bridge, an async appender - and referencing it directly is the
     * shortest way to reach its encoder.
     */
    public static LogbackConfigProbe forSpringBootConfig(String classpathResource,
                                                         String appenderName,
                                                         String replaceRefFrom,
                                                         String replaceRefTo) {
        String xml = withoutSpringElements(read(classpathResource))
                .replace("ref=\"" + replaceRefFrom + "\"", "ref=\"" + replaceRefTo + "\"");
        return of(xml, appenderName);
    }

    static String withoutSpringElements(String xml) {
        return xml
                .replaceAll("(?s)<springProperty[^>]*/>", "")
                .replaceAll("(?s)<springProfile[^>]*>", "")
                .replaceAll("(?s)</springProfile>", "");
    }

    private static String read(String classpathResource) {
        try (InputStream in = LogbackConfigProbe.class.getResourceAsStream(classpathResource)) {
            Objects.requireNonNull(in, () -> "No such classpath resource: " + classpathResource);
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new UncheckedIOException("Could not read " + classpathResource, e);
        }
    }

    @SuppressWarnings("unchecked")
    private static LogbackConfigProbe of(String xml, String appenderName) {
        LoggerContext context = new LoggerContext();
        JoranConfigurator configurator = new JoranConfigurator();
        configurator.setContext(context);
        try {
            configurator.doConfigure(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("Logback configuration did not load", e);
        }

        var appender = context.getLogger(Logger.ROOT_LOGGER_NAME).getAppender(appenderName);
        if (appender == null) {
            throw new IllegalStateException(
                    "No appender named '" + appenderName + "' is attached to the root logger. "
                            + "If it is nested inside a profile or a wrapping appender, use the "
                            + "four-argument forSpringBootConfig overload.");
        }
        if (!(appender instanceof OutputStreamAppender<ILoggingEvent> stream)) {
            throw new IllegalStateException(
                    "Appender '" + appenderName + "' is a " + appender.getClass().getName()
                            + ", which has no encoder to probe.");
        }
        return new LogbackConfigProbe(context, (Encoder<ILoggingEvent>) stream.getEncoder());
    }

    /** The bytes this configuration would emit for an INFO line carrying {@code message}. */
    public String encode(String message) {
        return encode(message, Level.INFO, Map.of());
    }

    /**
     * As {@link #encode(String)}, with MDC entries.
     *
     * <p>MDC keys become JSON fields, so this is how masking by field name is exercised -
     * a field is only maskable by name once it is a field, and a value interpolated into
     * the message text is not one.
     */
    public String encode(String message, Map<String, String> mdc) {
        return encode(message, Level.INFO, mdc);
    }

    public String encode(String message, Level level) {
        return encode(message, level, Map.of());
    }

    public String encode(String message, Level level, Map<String, String> mdc) {
        LoggingEvent event = new LoggingEvent();
        event.setLoggerContext(context);
        event.setLoggerName("probe");
        event.setLevel(level);
        event.setMessage(message);
        event.setTimeStamp(System.currentTimeMillis());
        // The encoder's providers read both of these directly. An event built without
        // them fails inside the encoder rather than in anything under test, which reads
        // as a broken test instead of the missing field it is.
        event.setThreadName("probe-thread");
        event.setMDCPropertyMap(Map.copyOf(mdc));
        return new String(encoder.encode(event), StandardCharsets.UTF_8);
    }
}
