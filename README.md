# logback-pii-masking

Redact e-mail addresses, bcrypt hashes and JWTs from Logback's JSON output — and, the
part that matters, **test that your real config file actually does it**.

Java 21 · Logback 1.5 · logstash-logback-encoder 8.0 · Apache-2.0

## Why a test harness, and not just a config snippet

Logback does not fail on configuration it does not understand. It writes one line to its
own status output and carries on:

```
Ignoring unknown property [messageConverter] in [net.logstash.logback.encoder.LogstashEncoder]
```

A masking rule attached through a property that does not exist therefore produces a
configuration that starts cleanly, logs normally, and masks nothing. Nothing downstream
looks wrong. The line ships.

A test that builds its own encoder passes in exactly that situation, every time, for as
long as it exists. `LogbackConfigProbe` loads **your file** instead:

```java
LogbackConfigProbe probe =
        LogbackConfigProbe.forSpringBootConfig("/logback-spring.xml", "CONSOLE_JSON");

assertThat(probe.encode("signed in: someone@example.com"))
        .doesNotContain("someone@example.com")
        .contains("[EMAIL_REDACTED]");
```

### The Spring Boot part

Under Spring Boot the appender that ships production logs usually lives inside
`<springProfile name="prod">`. Plain Joran has no rule for that element, so it skips the
body and the appender is never attached — the one appender you most need to test is the
one a test cannot reach.

`forSpringBootConfig` strips `<springProfile>` and `<springProperty>` and leaves
everything else, including the encoder under test, untouched. A four-argument overload
rewrites an `appender-ref` for the case where the appender you want is nested inside a
wrapping one (an async appender, an OpenTelemetry MDC bridge).

## Using the shipped appender

```xml
<include resource="io/github/klaus10/logmask/masking-included.xml"/>

<root level="INFO">
    <appender-ref ref="MASKED_JSON"/>
</root>
```

It uses `MaskingJsonGeneratorDecorator`, which rewrites values as the JSON is generated —
so it covers the formatted message, the stack trace and every custom field alike. A
message converter only ever sees the message.

Patterns are exposed as constants in `MaskingPatterns` for reuse, and a test in this repo
fails if they drift from the XML.

| pattern | mask |
|---|---|
| e-mail address | `[EMAIL_REDACTED]` |
| bcrypt hash (`$2a$`/`$2b$`/`$2y$`, cost, 53 chars) | `[PASSWORD_HASH_REDACTED]` |
| JWT (three base64url segments) | `[TOKEN_REDACTED]` |

Identifiers are deliberately left alone. An over-broad rule gets switched off the first
time somebody has to debug with it on, and then nothing is masked at all.

## This is a backstop, not a control

It catches the three shapes that leak when something logs an object whole — a domain
record with a `toString()`, an entity dumped at DEBUG. It cannot catch a name, an address,
a date of birth, a free-text note, or any identifier it has no pattern for.

Do not hand personal data to a log statement and rely on this to remove it. Fix the log
statement. This is what stands between you and the next one somebody adds.

## Installing

Not on Maven Central yet.

```bash
./gradlew publishToMavenLocal
```

```kotlin
dependencies {
    implementation("io.github.klaus10:logback-pii-masking:0.1.0")
}
```

`LogbackConfigProbe` is in the main source set, not test fixtures, so it is available from
your test code with a plain `testImplementation` dependency.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). A pattern with a demonstrable leak behind it is
very welcome.

## Licence

Apache-2.0. See [LICENSE](LICENSE).
