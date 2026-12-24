# Architecture and design boundaries

## Current data flow

1. The CLI receives a user-supplied indicator and explicit evidence source.
2. The classifier validates and canonicalizes supported IOC types.
3. The domain model validates evidence metadata and normalizes tags.
4. The JSONL store writes the full record set to a temporary file, flushes it, and atomically replaces the target.
5. The scoring function returns a deterministic explanation of evidence completeness.

## Data model

An indicator contains a canonical `value`, a `kind`, evidence records, tags, first/last-seen timestamps, and analyst context. Evidence records contain a source label, collection timestamp, optional HTTP(S) reference, confidence label, and notes.

Supported kinds in this release: IPv4, domain, HTTP(S) URL, SHA-256, and email. IPv6, CIDR ranges, file ingestion, and external feed integrations are not yet implemented.

## Trust boundaries

- Input indicators and imported JSON are untrusted.
- Evidence references are metadata; the application does not fetch them.
- The local JSONL file may contain sensitive case data and should be protected with filesystem permissions and appropriate backups.
- Scores measure documentation quality only; they do not infer maliciousness, severity, attribution, or compromise.
- No network scanning, exploitation, active probing, or automated blocking is performed.

## Reliability choices

- Standard-library-only runtime dependencies keep the core small.
- JSONL makes records inspectable and stream-friendly.
- Atomic replacement prevents partially written database files during normal local writes.
- Invalid persisted records fail with a path and line number instead of being silently skipped.
- Unit tests cover classification, validation, persistence, and scoring.

## Planned extensions

Future feed adapters must have explicit source allowlists, timeouts, response-size limits, schema validation, rate limits, provenance retention, and opt-in configuration. Relationship graphs must distinguish observed facts from analyst hypotheses. Any active assessment capability must remain opt-in, authorization-scoped, and separately documented.
