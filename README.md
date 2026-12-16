<div align="center">

# NexusOSINT

**A Python command-line toolkit for collecting and organizing public-source intelligence.**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776ab?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![License](https://img.shields.io/github/license/Zaman-Topu/Nexus-Osint?style=flat-square&logo=opensourceinitiative&logoColor=white)](LICENSE)
[![GitHub stars](https://img.shields.io/github/stars/Zaman-Topu/Nexus-Osint?style=flat-square&logo=github&logoColor=white)](https://github.com/Zaman-Topu/Nexus-Osint/stargazers)
[![Latest commit](https://img.shields.io/github/last-commit/Zaman-Topu/Nexus-Osint?style=flat-square&logo=git&logoColor=white)](https://github.com/Zaman-Topu/Nexus-Osint/commits/main)
[![Open issues](https://img.shields.io/github/issues/Zaman-Topu/Nexus-Osint?style=flat-square&logo=github&logoColor=white)](https://github.com/Zaman-Topu/Nexus-Osint/issues)

</div>

NexusOSINT provides individual reconnaissance commands and a multi-module dossier workflow. It combines public data sources, DNS and network checks, and local-file analysis, then can save findings as Markdown, JSON, and text reports.

Use it only for systems, accounts, and investigations you own or are authorized to assess. Depending on the command, NexusOSINT sends DNS, HTTP, or TLS requests to target services and external data providers. Those providers may log requests under their own policies. Results can be incomplete, stale, or incorrect and should be independently verified.

## Features

- **Identity and account research:** username profile checks, public GitHub information, email metadata and public breach lookups, phone-number metadata, and public Telegram information.
- **Domain and network research:** DNS and RDAP data, passive subdomain sources, HTTP security headers, IP enrichment, Shodan InternetDB lookups, and TLS certificate details.
- **Exposure checks:** SPF/DMARC analysis, cloud storage name checks, and CNAME takeover signature checks. Findings are indicators for authorized review, not proof of compromise.
- **Web and historical research:** search-engine results, generated search queries, AlienVault OTX data, and Internet Archive snapshots.
- **Local media and hardware utilities:** image EXIF extraction, reverse-image search links and file hashes, and MAC address/OUI analysis.
- **Reports:** individual modules save a Markdown report, JSON data file, and text summary by default. The `all` dossier workflow can also create an interactive HTML relationship graph.

Most current integrations do not require API keys. They do require internet access, and third-party services can impose rate limits, change their interfaces, or become unavailable. No particular coverage or result is guaranteed.

## Requirements

- Python 3.10 or later
- Git
- Internet access for live lookups; local image analysis and some MAC/OUI lookups can run offline

Dependencies are listed in [`requirements.txt`](requirements.txt). The project exposes the `nexusosint` command when installed.

## Installation

### Linux, macOS, and Windows

```bash
git clone https://github.com/Zaman-Topu/Nexus-Osint.git
cd Nexus-Osint
python -m venv .venv
```

Activate the virtual environment:

```bash
# Linux or macOS
source .venv/bin/activate

# Windows PowerShell
.\.venv\Scripts\Activate.ps1
```

Install the dependencies and CLI:

```bash
python -m pip install -r requirements.txt
python -m pip install -e .
nexusosint --help
```

Alternatively, run the source entry point without installing the CLI:

```bash
python osint.py --help
```

### Termux

```bash
pkg update
pkg install -y git python
git clone https://github.com/Zaman-Topu/Nexus-Osint.git
cd Nexus-Osint
python -m pip install -r requirements.txt
python -m pip install -e .
nexusosint --help
```

## Commands

Run `nexusosint --help` for the complete list of command aliases and options. Common commands:

| Command | Purpose |
|---|---|
| `all <target>` | Run the multi-module dossier workflow |
| `domain <domain>` | Gather domain, DNS, subdomain, and web-header information |
| `ip <address>` | Collect IP enrichment and diagnostic information |
| `user <handle>` | Check a handle against supported public profile sites |
| `github <handle>` | Review public GitHub profile and activity information |
| `email <address>` | Check email format, mail records, and available public exposure data |
| `phone <number>` | Parse phone-number and numbering-plan metadata |
| `shodan <address>` | Query the public Shodan InternetDB endpoint |
| `cloud <name>` | Check candidate cloud storage names |
| `urls <domain>` | Retrieve available passive URL and threat-intelligence data |
| `exif <file-or-url>` | Extract image metadata where available |
| `stealer <email-or-domain>` | Query the public infostealer intelligence integration |
| `darkweb <query>` | Search configured public indexes and gateways |
| `search <query>` | Retrieve supported web-search results and generate search queries |
| `telegram <handle>` | Retrieve information exposed by public Telegram pages |
| `mac <address>` | Normalize a MAC address and look up its OUI vendor |
| `reverse-img <file-or-url>` | Calculate local image hashes or provide reverse-search links |
| `wayback <domain-or-url>` | Query Internet Archive snapshot information |
| `ssl <host>` | Inspect a host's TLS certificate |
| `cases` | Browse saved investigation cases |
| `menu` | Open the interactive menu |
| `clean` | Remove bytecode cache and temporary files |

### Examples

Only run live commands against targets for which you have authorization. These examples use reserved domains or illustrative values:

```bash
# Show available commands and options
nexusosint --help
nexusosint domain --help

# Run individual modules without saving a case
nexusosint user your_handle --no-save
nexusosint domain example.com --no-save
nexusosint phone +12025550147 --no-save
nexusosint mac 00:03:93:11:22:33 --no-save

# Run the combined workflow for an authorized target
nexusosint all example.com --no-save
```

The `--no-save` flag skips writing case files. Omit it to save results locally.

### Common options

| Option | Description |
|---|---|
| `-o`, `--output-dir <path>` | Save the case in the specified directory instead of the default results directory |
| `-t`, `--timeout <seconds>` | Set the network timeout (default: `6.0`) |
| `-c`, `--concurrency <count>` | Set the worker count for supported asynchronous modules (default: `15`) |
| `-r`, `--region <code>` | Provide a default region for phone-number parsing, such as `BD` or `US` |
| `--no-save` | Do not write case files |
| `--no-banner` | Hide the startup banner |
| `--clear-cache` | Clear bytecode cache and temporary files before running a command |

## Output

By default, saved cases are written under `results/` in the project directory. Each case uses a target, scan mode, and timestamp in its directory name. Standard case files are:

```text
results/<target>_<mode>_<timestamp>/
├── report.md
├── data.json
└── summary.txt
```

The `all` dossier workflow may also write `visual_graph.html`. The graph loads Vis Network from a public CDN when opened, so its interactive visualization requires an internet connection. Review generated files before sharing them; reports may contain personal or sensitive information.

If you specify `--output-dir`, use a separate directory for each case to avoid replacing files from an earlier run.

## Testing

Run the test suite from the repository root:

```bash
python -m unittest discover -s tests -v
```

Tests cover parsing, report generation, module behavior, and mocked network responses. Passing tests do not verify that external services are currently available or that live results are complete.

## Responsible use and privacy

- Obtain permission before querying accounts, domains, IP addresses, or infrastructure that you do not own or administer.
- Use the tool in accordance with applicable laws and each external provider's terms of service.
- Live lookups disclose the relevant query or target to the external services contacted by that module; NexusOSINT cannot control their logging or retention.
- Results are saved locally by default. Protect case folders and remove them when they are no longer needed.
- NexusOSINT is an information-gathering tool. Treat findings as leads for human review, not as confirmation of a vulnerability or compromise.

For security issues, see [`SECURITY.md`](SECURITY.md). For contribution guidance, see [`CONTRIBUTING.md`](CONTRIBUTING.md).

## License

NexusOSINT is distributed under the MIT License. See [`LICENSE`](LICENSE).

## Maintainer

[@Zaman-Topu](https://github.com/Zaman-Topu)
