# Architecture and design boundaries

ADVERSARY-ATLAS has two local-first data domains: a sourced security-tool/framework catalog and an IOC/evidence registry.

## Tool catalog flow
1. CLI accepts metadata and a required provenance/source label.
2. SecurityTool validates required text fields, confidence, and optional HTTP(S) website.
3. Duplicate names are rejected case-insensitively to prevent silent overwrites.
4. JSONL persistence uses a temporary file, fsync, and atomic replacement.
5. Catalog export writes a versioned JSON envelope; import checks schema identifier, supported version, record structure, and model constraints.

## IOC flow
1. CLI receives a user-supplied indicator and explicit evidence source.
2. Classifier validates and canonicalizes supported IOC types.
3. Domain model validates evidence metadata and normalizes tags.
4. JSONL store atomically replaces the target.
5. Scoring returns a deterministic explanation of evidence completeness.

## Trust boundaries
- User metadata and persisted JSON are untrusted input.
- Website and evidence references are stored as metadata only; the application never fetches them.
- Declared licenses and capabilities are source claims, not legal or security certification.
- Local JSONL files may contain sensitive case data and require filesystem controls and backups.
- IOC scores measure documentation quality only; they do not infer maliciousness, severity, attribution, or compromise.
- No scanning, exploitation, active probing, or automated blocking is performed.

## Reliability
- Standard-library-only runtime dependencies.
- JSONL persistence with atomic replacement.
- Path and line-specific errors for malformed persisted records.
- Versioned catalog envelope for interchange.
- Explicit duplicate rejection for tool names.

Future feed adapters require explicit allowlists, timeouts, response limits, schema validation, rate limits, provenance retention, and opt-in configuration.
