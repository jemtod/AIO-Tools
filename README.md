# AIO Tools

A desktop toolkit built with Python and PyQt6 for managing data, exploring SQLite databases, and running security checks from one application.

> [!WARNING]
> Use network features, URL scanners, SQL Injection checks, and Dump SQL only on systems you own or are explicitly authorized to test. Verify the target and scope before starting a scan.

## Features

| Module | What it provides |
| --- | --- |
| **Data Dumper** | Import JSON and CSV files, preview data, filter by key-value pairs, export to JSON/CSV/SQL, and review export history. |
| **Security Tester** | Scan port ranges and common ports, generate and verify MD5/SHA1/SHA256/SHA512 hashes, check password strength, check common passwords, inspect SSL/TLS certificates, and review security headers. |
| **Database Explorer** | Connect to SQLite databases, list tables, inspect schemas, preview rows, run custom queries, and export tables to JSON/CSV/SQL. Queries are read-only by default. |
| **Dork Scanner** | Manage dork lists, collect URLs from DuckDuckGo or Bing, configure HTTP/HTTPS proxies, inspect URL patterns and SQL Injection indicators, and export results. |
| **Fast Scanner** | A subtab inside **Dork Scanner** for parallel dork and URL scans with progress logs and cancellation support. |
| **SQL Injection and Dump SQL** | Test parameterized URLs, retain evidence-backed findings, and retrieve database information, schemas, or data from endpoints that are confirmed vulnerable and authorized for testing. These features are available inside the **Dork Scanner** tab. |

The application has four top-level tabs: **Data Dumper**, **Security Tester**, **Database Explorer**, and **Dork Scanner**. The fast scanner, SQL Injection checks, and Dump SQL tools are opened from the last tab.

## Typical workflow

1. Start the application and choose a module from the top-level tabs.
2. Provide the file, database, URL, or host required by that module.
3. Run the operation, review its logs and results, and export a report when needed.
4. Review scanner evidence and validate findings manually before calling a target vulnerable.

Common workflows:

- **Data:** `Import` → preview or filter → `Export`.
- **SQLite:** `Connect` → select a table → inspect its schema or preview → query or export.
- **URLs:** load dorks or a URL list → collect URLs → run URL Scanner or Fast Scanner → review findings.

## Understanding scanner statuses

| Status | Meaning |
| --- | --- |
| **Confirmed** | The target response contains a recognized SQL error signature. This is strong evidence for review, not a replacement for manual verification. |
| **Potential** | True and false requests produced a meaningful response difference. The result needs follow-up testing. |
| **Indication** | A URL parameter pattern or error signal provides an early, low-confidence indication. |
| **Inconclusive** | A request failed, timed out, or did not provide enough information to reach a conclusion. |
| **Not detected** | The checks that ran found no evidence. This does not prove that the target is safe. |
| **Not testable / Cancelled** | The URL had no parameter that could be tested, or the operation was stopped before it finished. |

## Installation

Requirements:

- Python 3.8 or newer
- `pip`
- The application dependencies in `requirements.txt`

From the project root:

```bash
python -m venv .venv
```

Activate the virtual environment:

```bash
# Linux or macOS
source .venv/bin/activate

# Windows PowerShell
.venv\Scripts\Activate.ps1
```

Install the dependencies and start the application:

```bash
python -m pip install -r requirements.txt
python run.py
```

The main dependencies are PyQt6 for the interface, Requests for HTTP requests, and `ddgs` for DuckDuckGo searches.

## Running tests

Install the development dependencies, then run the test suite from the project root:

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

The tests cover data exports, SQLite identifier validation, default write blocking for database queries, scanner finding statuses, evidence handling, and scan cancellation.

## Limitations and security notes

- The scanner does not provide a target allowlist. Confirm that every host and URL is within the approved scope before starting a check.
- Scanner results are indicators based on HTTP responses. Review `Potential`, `Indication`, and `Inconclusive` results further.
- **Dump SQL** can read schema and data from vulnerable endpoints. Use it only in a test environment or against a target covered by written authorization.
- **Database Explorer** currently supports SQLite only. A query that changes data is blocked on the first attempt and requires explicit confirmation.
- Search engine results may change or be incomplete. Save evidence and the scan time when a report needs to be audited.

## Project structure

```text
run.py                Application launcher
src/main.py           Qt entry point
src/tools/            Import, database, scanner, and dumper logic
src/ui/               PyQt6 interface
src/utils/            Database, security, and logging helpers
tests/                Automated tests
requirements.txt      Application dependencies
requirements-dev.txt  Test dependencies
```

## License

MIT. See [LICENSE](LICENSE).
