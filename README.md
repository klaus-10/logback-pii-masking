# logback-pii-masking

Redact tokens, API keys, password hashes and personal data from Logback's JSON output —
and, the part that matters, **test that your real config file actually does it**.

36 value patterns across 5 tiers, ~50 field names, 98 tests.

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

## Using it

One line, with the default tiers:

```xml
<include resource="io/github/klaus10/logmask/masking-included.xml"/>

<root level="INFO">
    <appender-ref ref="MASKED_JSON"/>
</root>
```

Or compose it yourself. Each tier is a `ValueMasker`, registered through the extension
point the encoder already provides — so this is the upstream decorator, configured the
upstream way, and every part of its documentation applies unchanged:

```xml
<encoder class="net.logstash.logback.encoder.LogstashEncoder">
    <jsonGeneratorDecorator class="net.logstash.logback.mask.MaskingJsonGeneratorDecorator">
        <defaultMask>[REDACTED]</defaultMask>

        <valueMasker class="io.github.klaus10.logmask.CredentialMasker"/>
        <valueMasker class="io.github.klaus10.logmask.VendorKeyMasker"/>
        <valueMasker class="io.github.klaus10.logmask.PersonalDataMasker"/>
        <valueMasker class="io.github.klaus10.logmask.FinancialMasker"/>

        <fieldMasker class="io.github.klaus10.logmask.SensitiveFieldNameMasker"/>

        <!-- your own, alongside -->
        <path>myOwnSensitiveField</path>
        <valueMask>
            <value>PATIENT-[0-9]{6}</value>
            <mask>[PATIENT_REDACTED]</mask>
        </valueMask>
    </jsonGeneratorDecorator>
</encoder>
```

Nothing here subclasses anything of upstream's. An earlier version did — it extended
`MaskingJsonGeneratorDecorator` and overrode `start()` to register patterns before calling
`super`. That worked, but it assumed the superclass compiles its patterns *during*
`start()` and not before, which no part of the upstream API promises. A release that
validated earlier would have left the decorator in place, masking nothing, silently. That
is the exact failure this library exists to catch, so it had no business being in the
library.

## Tiers

| tier | default | covers |
|---|---|---|
| `CREDENTIALS` | **on** | JWTs, bcrypt and the modular-crypt-format hashes (argon2, scrypt, PBKDF2, sha-crypt), PEM private key blocks, Basic and Bearer headers, credentials embedded in URLs, `password=` in connection strings |
| `VENDOR_KEYS` | **on** | AWS, GitHub, GitLab, Grafana Cloud, Slack, Stripe, Google, SendGrid, Twilio, npm, PyPI, Mailgun, Telegram, and the `sk-` family used by OpenAI and Anthropic |
| `PERSONAL` | **on** | e-mail addresses, E.164 phone numbers, US SSNs, Italian codice fiscale |
| `FINANCIAL` | off | payment card numbers (Visa, Mastercard, Amex, Discover), IBANs |
| `NETWORK` | off | IPv4, IPv6, MAC addresses |

`FINANCIAL` is off because a regex cannot check a Luhn digit: a 16-digit domain identifier
beginning with a 4 is indistinguishable from a Visa number and will be masked. There is a
test asserting exactly that, so the cost is visible before you enable it.

`NETWORK` is off for a different reason. Source addresses are usually the first thing
somebody needs during an incident, and a team that cannot correlate a request to an IP
tends to switch masking off entirely — losing every other tier with it.

### Field names come first

Before any pattern runs, about 50 common field names — `password`, `token`, `apiKey`,
`authorization`, `cvv`, `ssn`, `dateOfBirth` and so on — are masked **by name**, at any
depth. That mechanism has no false positives at all and, per the upstream docs, costs far
less than matching by value: a field called `password` is redacted without any regex
having to recognise what is inside it.

It catches what no pattern can. `hunter2` has no structure; nothing in the pattern set
will ever match it. Its field name is the only thing that saves it.

It is opt-in like everything else: omit the `<fieldMasker>` line and you do not get it.
`new SensitiveFieldNameMasker(names, mask)` takes your own list if the defaults do not fit.

### What keeps a set this large usable

`FalsePositiveCorpusTest` runs ordinary log lines — UUIDs, trace ids, ISO timestamps,
semver, git SHAs, stack frames, SQL, file paths, and prose beginning "Basic
authentication…" — through **every tier at once** and asserts nothing is touched.

That test is the reason the set can grow. A rule broad enough to catch one more secret is
usually also broad enough to eat something an operator needs, and the result of that is
never a careful narrowing — it is somebody disabling masking mid-incident and never
re-enabling it. Three patterns here carry an explicit digit-lookahead purely so they stop
matching English: without it, `Basic authentication failed` and a service named
`sk-scheduler-integration-test` both get redacted.

If a secret and an ordinary identifier cannot be told apart by shape, it does not get a
pattern. It gets a field name.

## This is a backstop, not a control

It catches things with a recognisable shape: a token, a key, a hash, a card number. It
cannot catch a person's name, a street address, a diagnosis or a free-text note — those
look exactly like ordinary prose, and a pattern loose enough to match them would redact
the whole line. Masking by field name closes part of that gap; nothing closes all of it.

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
