# Contributing

Small, focused changes are the easiest to accept. A bug report naming a case this gets
wrong is worth as much as a patch.

## Getting a build

```bash
./gradlew build
```

Java 21 is required; the Gradle toolchain will fetch one if your default JDK is older.
No external services are needed; the tests are self-contained.

## What a good change looks like

**Every behavioural change comes with a test that fails without it.** Not as a formality:
a masking test that builds its own encoder passes even when the real config file wires the
masking through a property that does not exist. Drive the real file, through
`LogbackConfigProbe`.

If you are unsure whether a test really covers the case, reintroduce the bug locally and
check that it goes red.

**Comments explain why, not what.** The existing ones record the failure that motivated a
line. Match that; a comment restating the code is noise.

## Scope

In scope: correctness, masking patterns with a demonstrable leak behind them, support for more
logback and encoder shapes in the probe, better failure messages.

Out of scope: anything that makes the masking broad enough to eat identifiers — an over-broad rule gets
switched off, and then nothing is masked at all.

## Security

Do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).

## Licence

Contributions are accepted under Apache-2.0, the licence of this repository.
