# ADVERSARY-ATLAS

**Evidence-first defensive threat intelligence and security-tool knowledge registry.**

ADVERSARY-ATLAS is an open-source, local-first Python toolkit for documenting security indicators and building a provenance-backed catalog of security tools and frameworks. It records what a tool does, its declared license, capabilities, operational risks, defensive uses, and the sources behind those claims.

> **Status:** Initial alpha implementation. The local IOC registry and security-tool catalog are implemented. This is not a live threat-intelligence service, vulnerability scanner, exploit framework, attribution engine, or malware verdict system.

## What works

### Security-tool and framework catalog
- Record tool/framework name, category, description, source/provenance, declared license, and website.
- Document capabilities, operational risks, defensive uses, tags, and source confidence.
- Prevent silent duplicate-name overwrites.
- Persist locally as JSON Lines with atomic file replacement.
- Export a versioned JSON catalog (schema version 1).
- Import catalogs through the Python API with schema-version and record validation.
- Store metadata only: catalog inclusion is not an endorsement or safety guarantee.

### IOC and evidence registry
- Normalize IPv4 addresses, domains, HTTP(S) URLs, SHA-256 hashes, and email addresses.
- Attach evidence source labels, optional public references, confidence, analyst context, and tags.
- Merge evidence into matching indicators.
- Produce transparent record-completeness scores—not threat verdicts.
- List records and export JSON.

## Install

Requires Python 3.10 or newer. Linux is supported and CI-tested on Ubuntu for Python 3.10–3.12. Runtime has no required third-party dependencies. macOS and Windows are intended to work but are not in the current automated matrix.

    python -m venv .venv
    source .venv/bin/activate
    python -m pip install .
    atlas --help

For development:

    python -m pip install -e ".[dev]"
    ruff check .
    pytest --cov=adversary_atlas --cov-report=term-missing

## Quick start: catalog a tool

    atlas tool add "Example Framework" \
      --category "security assessment" \
      --description "A factual description from project documentation." \
      --source "Official project documentation" \
      --license "MIT" \
      --website "https://example.org" \
      --capability "configuration auditing" \
      --risk "requires authorization and careful scope control" \
      --defensive-use "review systems owned by your organization" \
      --tag "assessment" --confidence high

    atlas tool list
    atlas tool export --output tool-catalog.json

Use --tools-db ./data/tools.jsonl to select a different catalog file. Each entry requires a source label. A declared license is descriptive metadata and should be checked against upstream license text.

## Quick start: record an indicator

    atlas add example.com --source "analyst observation" --confidence medium --tag review
    atlas list
    atlas export --output indicators.json

The IOC database defaults to atlas.jsonl; override it with --db ./data/case.jsonl.

## CLI overview

| Command | Purpose |
|---|---|
| atlas tool add NAME ... | Add a sourced tool/framework record |
| atlas tool list | List catalog entries |
| atlas tool export --output FILE | Export versioned catalog JSON |
| atlas tool import --input FILE | Validate and import a versioned catalog |
| atlas add VALUE --source LABEL | Add an IOC and evidence |
| atlas list | List IOC records and completeness assessments |
| atlas export --output FILE | Export IOC records as JSON |
| atlas --help | Show help |

Run atlas tool add --help and atlas add --help for complete options.

## Catalog schema

The versioned catalog envelope contains schema = adversary-atlas.tool-catalog, schema_version = 1, and a tools array. JSON Schema is published at schemas/tool-catalog-v1.json. Python helpers are in adversary_atlas.catalog. The CLI import command rejects unsupported versions, malformed records, and duplicate names rather than silently overwriting local data.

The application does not fetch submitted websites or evidence references. Local JSONL may contain sensitive case context; protect it with filesystem permissions, backups, and your retention policy.

## IOC completeness scoring

The score measures record completeness and evidence strength, not maliciousness:
- Up to 40 points for attached evidence (20 per source, capped).
- 25 points if any evidence is marked high confidence, otherwise 15 for medium confidence.
- 10 points for analyst context.
- 5 points for tags.
- Levels: low (0–34), medium (35–69), high (70–100).

A high score means a better documented record. It is not threat severity, probability, attribution, or proof of compromise.

## Platform and verification

- Python 3.10, 3.11, and 3.12 on Ubuntu Linux in GitHub Actions.
- Ruff lint checks and pytest coverage.
- No runtime third-party dependencies.
- Windows/macOS compatibility is intended but not CI-verified.

## Safety

Designed for defensive documentation and analysis. The program does not execute cataloged tools, fetch external sources, scan networks, exploit systems, collect credentials, deliver payloads, or autonomously block activity. Users remain responsible for authorization, source accuracy, license verification, and sensitive-data handling. Tool metadata is not an endorsement.

See SECURITY.md, docs/ARCHITECTURE.md, and LICENSE. Planned future work may include allowlisted feed adapters, source freshness workflows, analyst timelines, relationship graphs, and report generation; those features are not shipped.


---

## Historical account closeout

**Status:** This repository is preserved as a historical source project. The PepeClaus identity was a secondary holiday-alt / holiday-gauntlet campaign identity and is retired as the active creator identity. The creator's primary public identity is [HuffmanMainNode](https://github.com/HuffmanMainNode). This fork is part of a documentation-only transition proposal; it is not a declaration that this repository has been transferred, renamed, archived, or placed under ongoing maintenance.

Repository-specific state at closeout: the README identifies this as an initial alpha implementation. It documents a local IOC/evidence registry and security-tool catalog, with explicit limits: it is not a live threat-intelligence service, scanner, exploit framework, attribution engine, or malware verdict system. No production readiness or security audit is claimed.

The original PepeClaus roadmap was not fully published as planned. The current independent movement is [GateSmashers](https://github.com/HuffmanMainNode/GateSmashers); it is not represented as a direct code successor to this repository. No direct successor is designated for this repository by this notice. The original source repository remains at its existing URL unless its owner separately approves a transfer or rename. This README does not create a Git transport redirect.
