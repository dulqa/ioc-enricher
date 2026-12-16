# ioc-enricher

[![CI](https://github.com/dulqa/ioc-enricher/actions/workflows/ci.yml/badge.svg)](https://github.com/dulqa/ioc-enricher/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

**Fast IOC triage for SOC analysts.** Paste an alert, a threat report or a log excerpt, and `ioc-enricher`
pulls out every IP, domain, URL and file hash, checks them against several threat-intelligence sources,
and returns one verdict per indicator, plus a report you can paste into the ticket.

It automates the most repetitive part of L1/L2 triage: opening five browser tabs for every indicator.

```text
$ ioc-enricher -f examples/sample_alert.txt
IOC                                       TYPE     VERDICT
-------------------------------------------------------------
http://malware-test.example/payload.bin   url      UNKNOWN
    - VirusTotal         UNKNOWN     not found in dataset
44d88612fea8a8f36de82e1278abb02f          md5      MALICIOUS
    - VirusTotal         MALICIOUS   61/72 engines malicious
    - AlienVault OTX     SUSPICIOUS  seen in 3 pulse(s)
10.20.4.17                                ipv4     UNKNOWN
    skipped: private/reserved IP address
185.220.101.1                             ipv4     MALICIOUS
    - VirusTotal         SUSPICIOUS  2/94 engines malicious
    - AbuseIPDB          MALICIOUS   confidence 100%, 412 reports in 90d, Tor exit node
    - Shodan InternetDB  UNKNOWN     ports 80,443,9001,9002; tags self-signed,tor
...
```
<sub>Illustrative output with all API keys configured. Exact numbers change daily.</sub>

## Features

- **IOC extraction from free text**: URLs, IPv4/IPv6, domains, MD5/SHA1/SHA256. File names such as
  `invoice.pdf.exe` are not mistaken for domains, and e-mail addresses don't leak out as domains.
- **Refanging**: `hxxps://evil[.]example[.]com`, `1.2.3[.]4`, `evil(dot)com` and similar are restored automatically.
- **4 intelligence sources**

  | Provider | IOC types | API key | Free tier |
  |---|---|---|---|
  | [VirusTotal](https://www.virustotal.com) | IPv4, domain, URL, hashes | `VT_API_KEY` | 4 req/min, 500/day |
  | [AbuseIPDB](https://www.abuseipdb.com) | IPv4, IPv6 | `ABUSEIPDB_API_KEY` | 1,000 checks/day |
  | [AlienVault OTX](https://otx.alienvault.com) | IPv4, IPv6, domain, hashes | `OTX_API_KEY` | generous |
  | [Shodan InternetDB](https://internetdb.shodan.io) | IPv4 | none | free |

- **One verdict per IOC** (`MALICIOUS` > `SUSPICIOUS` > `CLEAN` > `UNKNOWN`), taken from the most severe
  successful provider answer.
- **Private/reserved IPs are skipped**, so internal addresses never go to third-party services.
- **Rate limiting and a local cache** (24h by default) to stay inside free API quotas.
- **Output formats**: console table, JSON, CSV, and **Markdown for tickets** (sorted by severity, with links).
- **Built for automation**: reads stdin, and `--fail-on malicious` sets the exit code for scripts and SOAR playbooks.
- Never crashes on API errors: timeouts, 401/429 and malformed responses become per-provider error entries.

## Quick start

```bash
git clone https://github.com/dulqa/ioc-enricher.git
cd ioc-enricher
pip install -e .

cp .env.example .env        # add the API keys you have (all free)
ioc-enricher 8.8.8.8 hxxp://evil[.]example/login 44d88612fea8a8f36de82e1278abb02f
```

## Usage

```bash
# indicators as arguments (defanged is fine)
ioc-enricher 185.220.101[.]1 bad-domain.example

# extract everything from an alert / report / e-mail body
ioc-enricher -f alert.txt

# ticket-ready Markdown report
ioc-enricher -f alert.txt --format md -o report.md

# pipe from other tools (PowerShell or bash)
Get-Content proxy.log | ioc-enricher --providers vt,abuseipdb
cat iocs.txt | ioc-enricher --format csv > enriched.csv

# only list what would be looked up
ioc-enricher -f threat_report.txt --extract-only

# use in a script: exit code 1 if anything is malicious
ioc-enricher -f iocs.txt --fail-on malicious --format json -o result.json
```

| Option | Description |
|---|---|
| `-f FILE` | extract IOCs from a text file (`-` for stdin) |
| `-p vt,abuseipdb,otx,shodan` | choose providers (default: all that have keys) |
| `--format table\|json\|csv\|md` | output format |
| `-o FILE` | write report to a file |
| `--extract-only` | no lookups, just print extracted IOCs |
| `--no-cache`, `--cache-ttl H` | cache control |
| `--vt-rpm N` | VirusTotal requests/minute (4 for the public API) |
| `--fail-on suspicious\|malicious` | non-zero exit code when the threshold is reached |

## Verdict logic

| Source | MALICIOUS | SUSPICIOUS | CLEAN |
|---|---|---|---|
| VirusTotal | ≥ 3 engines malicious | 1-2 malicious or any suspicious | 0 detections |
| AbuseIPDB | confidence ≥ 75% | confidence ≥ 25% | below 25% or whitelisted |
| OTX | - | referenced in ≥ 1 pulse | no pulses or whitelisted |
| Shodan InternetDB | - | tagged `compromised`, `malware`, `c2` | - (exposure info only) |

The thresholds are class attributes in `ioc_enricher/providers/*.py` and are easy to tune to your SOC's risk appetite.

> A `CLEAN` verdict means *no source has seen anything bad*. It does not prove the indicator is safe,
> and the analyst still makes the final call.

## How it works

```text
text / args / stdin
        |
   extractor.py   refang -> regex extraction -> validation -> de-duplication
        |
   enricher.py    skip private IPs -> cache -> providers (rate limited) -> aggregate verdict
        |
   report.py      table | json | csv | markdown
```

```text
ioc_enricher/
├── cli.py              # argument parsing, .env loading, exit codes
├── extractor.py        # refang + IOC extraction/classification
├── enricher.py         # orchestration + verdict aggregation
├── cache.py            # JSON cache with TTL
├── report.py           # output renderers
└── providers/          # one module per threat-intel source
    ├── base.py         # shared HTTP, error handling, rate limiting
    ├── virustotal.py
    ├── abuseipdb.py
    ├── otx.py
    └── shodan_internetdb.py
```

Adding a source means subclassing `Provider`, implementing `_lookup()` and registering it in `providers/__init__.py`.

## Development

```bash
pip install -e ".[dev]"
pytest          # 71 tests, all HTTP calls are mocked
ruff check .
```

## Roadmap

- [ ] URLhaus / ThreatFox / MalwareBazaar (abuse.ch) providers
- [ ] GreyNoise to separate internet background noise from targeted activity
- [ ] Concurrent lookups for providers without strict rate limits
- [ ] STIX 2.1 export

## Related projects

- [phish-analyzer](https://github.com/dulqa/phish-analyzer): `phish-analyzer mail.eml --iocs | ioc-enricher`
- [log-hunter](https://github.com/dulqa/log-hunter): threat hunting in Windows and Linux logs
- [detection-rules](https://github.com/dulqa/detection-rules): Sigma detections for Splunk, Sentinel, Elastic and QRadar

## Disclaimer

Only submit indicators you are allowed to share. Anything sent to VirusTotal can become visible to
other VirusTotal users. Respect each provider's terms of service.

## License

MIT, see [LICENSE](LICENSE).
