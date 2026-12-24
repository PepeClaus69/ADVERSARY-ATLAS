# ADVERSARY-ATLAS

**Evidence-first defensive threat intelligence and attack-surface inventory toolkit.**

ADVERSARY-ATLAS is an open-source Python toolkit for collecting, normalizing, documenting, and prioritizing security indicators with explicit provenance. Its first release focuses on a reliable local data foundation and a transparent CLI. It is designed for defensive security teams, researchers, and maintainers.

> **Status:** Early development. The current implementation is a local IOC registry and evidence-quality prioritizer—not a live threat feed, scanner, attribution engine, or malware verdict system.

## What works today

- Normalize IPv4 addresses, domains, HTTP(S) URLs, SHA-256 hashes, and email addresses.
- Attach evidence source labels, optional public references, collection timestamps, confidence labels, analyst context, and tags.
- Store records locally as JSON Lines with atomic file replacement.
- Merge new evidence into an existing matching indicator.
- Produce deterministic, explainable record-completeness scores.
- List records and export portable JSON.
- Run automated tests and lint checks in GitHub Actions across Python 3.10–3.12.

## Quick start

Requires Python 3.10 or newer. Linux is a supported platform; the automated CI suite runs on `ubuntu-latest` and tests Python 3.10, 3.11, and 3.12. The package uses standard Python functionality and has no required operating-system-specific dependencies. macOS and Windows are also intended to work with a compatible Python installation.

```bash
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell
# .venv\Scripts\Activate.ps1

python -m pip install -e .
atlas add example.com --source "analyst note" --confidence medium --tag phishing-review
atlas list
atlas export --output indicators.json
```

The default local database is `atlas.jsonl`. Override it with `--db`:

```bash
atlas --db ./data/case-001.jsonl add 192.0.2.10 --source "lab observation" --confidence high
atlas --db ./data/case-001.jsonl list
```

Use reserved documentation IP ranges such as `192.0.2.0/24` in examples and tests. Do not probe systems without explicit authorization.

## CLI reference

| Command | Purpose |
|---|---|
| `atlas add VALUE --source LABEL` | Classify and store an indicator with evidence |
| `atlas list` | Print stored records and their explainable assessments |
| `atlas export --output FILE` | Export all records as a JSON array |
| `atlas --help` | Show top-level help |
| `atlas add --help` | Show add options |

Add options: `--reference` accepts an optional HTTP(S) evidence URL; `--confidence` accepts `low`, `medium`, `high`, or `unknown`; `--tag` may be repeated; `--context` stores analyst notes.

## How prioritization works

The score measures **record completeness and evidence strength**, not whether an indicator is malicious:

- Up to 40 points for attached evidence (20 per source, capped).
- 25 points if any evidence is marked high confidence, otherwise 15 for medium confidence.
- 10 points for analyst context.
- 5 points for tags.
- Score is capped at 100; levels are low (0–34), medium (35–69), and high (70–100).

A high score means a better documented record. It is not a threat severity rating, probability, or automated verdict. Review evidence quality, freshness, relevance, and false-positive risk before acting.

## Architecture

- `models.py`: typed evidence and indicator records with validation.
- `indicators.py`: deterministic IOC classification and canonicalization.
- `store.py`: JSONL persistence with atomic replacement and line-specific parse errors.
- `scoring.py`: transparent evidence-completeness scoring.
- `cli.py`: command-line interface.
- `tests/`: unit and persistence tests.
- `.github/workflows/ci.yml`: Python matrix CI, lint, and test coverage.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for design boundaries and [SECURITY.md](SECURITY.md) for responsible-use and vulnerability reporting guidance.

## Development

```bash
python -m pip install -e ".[dev]"
ruff check .
pytest --cov=adversary_atlas --cov-report=term-missing
```

## Safety and scope

ADVERSARY-ATLAS is intended for defensive analysis of systems and data you own or are authorized to assess. It does not perform network scanning, exploitation, credential collection, payload delivery, or autonomous response. Imported indicators are untrusted input. Do not treat a match or score as proof of compromise.

## Roadmap

1. Harden the local data model, parsing, validation, and test coverage.
2. Add versioned import/export schemas and deduplication controls.
3. Add provenance-aware feed adapters with explicit allowlists, rate limits, and safe parsing.
4. Add analyst workflows, timelines, and graph views based on verified relationships.
5. Add reproducible evaluation fixtures, signed releases, and operational documentation.

Roadmap items are planned, not shipped, until implemented and tested.

## Contributing

Issues and pull requests are welcome. Please include a minimal reproducible example, expected behavior, and tests for behavior changes. Never submit secrets, private indicators, or personal data in public issues.

## License

MIT. See [LICENSE](LICENSE).
