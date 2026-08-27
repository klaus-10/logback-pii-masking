# Security policy

## Reporting a vulnerability

Report privately through GitHub's
[private vulnerability reporting](https://github.com/klaus-10/logback-pii-masking/security/advisories/new)
on this repository, rather than in a public issue.

This is a small volunteer-maintained project with no paid support and no service-level
commitment. Expect acknowledgement within a week.

## Scope

The masking here is a backstop against accidental disclosure, not a security boundary. It
matches three specific shapes — e-mail addresses, bcrypt hashes and JWTs — and cannot
recognise names, addresses, dates of birth, free-text notes, or any identifier it has no
pattern for.

A report that it fails to redact something it never claimed to recognise is a feature
request, and a welcome one. A report that a documented pattern does not fire on a value it
should match is a bug.
