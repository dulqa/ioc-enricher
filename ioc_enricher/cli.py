"""Command line interface."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import __version__
from .cache import DEFAULT_CACHE_PATH, Cache
from .enricher import Enricher
from .extractor import extract_iocs, parse_ioc
from .models import IOC, Verdict
from .providers import ALL_PROVIDERS, Provider, VirusTotal
from .report import render

EPILOG = """examples:
  ioc-enricher 8.8.8.8 hxxps://evil[.]example[.]com/login 44d88612fea8a8f36de82e1278abb02f
  ioc-enricher -f alert.txt --format md -o report.md
  Get-Content proxy.log | ioc-enricher --providers vt,abuseipdb
  ioc-enricher -f iocs.txt --extract-only

API keys are read from environment variables or a .env file in the current directory:
  VT_API_KEY, ABUSEIPDB_API_KEY, OTX_API_KEY  (Shodan InternetDB needs no key)
"""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ioc-enricher",
        description="Enrich IPs, domains, URLs and file hashes with threat intelligence for SOC triage.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("iocs", nargs="*", help="indicators to look up (defanged values are accepted)")
    parser.add_argument(
        "-f", "--file", help="extract IOCs from a text file (alert, report, log, e-mail); '-' reads stdin"
    )
    parser.add_argument(
        "-p", "--providers", default="all",
        help=f"comma-separated list of providers: {', '.join(ALL_PROVIDERS)} (default: all configured)",
    )
    parser.add_argument("--format", choices=["table", "json", "csv", "md"], default="table")
    parser.add_argument("-o", "--output", help="write the report to a file instead of stdout")
    parser.add_argument("--extract-only", action="store_true", help="only extract and print IOCs, no lookups")
    parser.add_argument("--no-cache", action="store_true", help="always query the providers")
    parser.add_argument(
        "--cache-ttl", type=float, default=24.0, metavar="HOURS", help="cache lifetime in hours (default 24)"
    )
    parser.add_argument(
        "--vt-rpm", type=int, default=4, metavar="N",
        help="VirusTotal requests per minute (public API allows 4; raise it for a premium key)",
    )
    parser.add_argument(
        "--fail-on", choices=["suspicious", "malicious"],
        help="exit with code 1 if any IOC reaches this verdict (useful in scripts/SOAR playbooks)",
    )
    parser.add_argument("--no-color", action="store_true", help="disable coloured output")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def load_dotenv(path: Path) -> None:
    """Minimal .env loader (KEY=VALUE per line). Existing environment variables win."""
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip().removeprefix("export ").strip()
        os.environ.setdefault(key, value.strip().strip("'\""))


def collect_iocs(args: argparse.Namespace) -> tuple[list[IOC], list[str]]:
    """Gather IOCs from arguments, a file or stdin. Returns (iocs, unrecognised values)."""
    iocs: list[IOC] = []
    unknown: list[str] = []
    for value in args.iocs:
        ioc = parse_ioc(value)
        if ioc:
            iocs.append(ioc)
        else:
            unknown.append(value)

    text = None
    if args.file == "-":
        text = sys.stdin.read()
    elif args.file:
        text = Path(args.file).read_text(encoding="utf-8", errors="replace")
    elif not args.iocs and not sys.stdin.isatty():
        text = sys.stdin.read()
    if text:
        iocs.extend(extract_iocs(text))

    return list(dict.fromkeys(iocs)), unknown


def build_providers(selection: str, vt_rpm: int) -> tuple[list[Provider], list[str]]:
    """Instantiate the requested providers. Returns (enabled providers, warnings)."""
    explicit = selection.strip().lower() != "all"
    keys = [k.strip().lower() for k in selection.split(",") if k.strip()] if explicit else list(ALL_PROVIDERS)

    providers: list[Provider] = []
    warnings: list[str] = []
    for key in keys:
        cls = ALL_PROVIDERS.get(key)
        if cls is None:
            raise SystemExit(f"error: unknown provider '{key}'. Choose from: {', '.join(ALL_PROVIDERS)}")
        kwargs = {"min_interval": 60.0 / vt_rpm} if cls is VirusTotal and vt_rpm > 0 else {}
        provider = cls(**kwargs)
        if provider.enabled:
            providers.append(provider)
        else:
            warnings.append(f"{cls.name} disabled: set {cls.env_var}")
    return providers, warnings


def _use_color(args: argparse.Namespace) -> bool:
    if args.no_color or args.output or os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return False
    if os.name == "nt":
        os.system("")  # enables ANSI escape sequences in the classic Windows console
    return True


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")  # IDN/Unicode URLs must never crash a cp1251/cp1252 console
    load_dotenv(Path(".env"))

    iocs, unknown = collect_iocs(args)
    for value in unknown:
        print(f"warning: '{value}' is not a recognised IOC, skipped", file=sys.stderr)
    if not iocs:
        print("error: no IOCs found. Pass them as arguments, with -f FILE or via stdin.", file=sys.stderr)
        return 2

    if args.extract_only:
        output = "\n".join(f"{ioc.type.value}\t{ioc.value}" for ioc in iocs)
        _write(output, args.output)
        return 0

    providers, warnings = build_providers(args.providers, args.vt_rpm)
    for warning in warnings:
        print(f"note: {warning}", file=sys.stderr)
    if not providers:
        print("error: no providers enabled - configure at least one API key (see --help).", file=sys.stderr)
        return 2

    cache = None if args.no_cache else Cache(DEFAULT_CACHE_PATH, args.cache_ttl)
    enricher = Enricher(providers, cache)
    show_progress = sys.stderr.isatty()
    results = []
    try:
        for n, ioc in enumerate(iocs, 1):
            if show_progress:
                print(f"\r[{n}/{len(iocs)}] {ioc.value[:60]:<60}", end="", file=sys.stderr, flush=True)
            results.append(enricher.enrich(ioc))
    except KeyboardInterrupt:
        print("\ninterrupted - reporting partial results", file=sys.stderr)
    finally:
        if show_progress:
            print("\r" + " " * 80 + "\r", end="", file=sys.stderr)
        if cache:
            cache.save()

    _write(render(results, args.format, color=_use_color(args)), args.output)

    if args.fail_on:
        threshold = Verdict.MALICIOUS if args.fail_on == "malicious" else Verdict.SUSPICIOUS
        if any(r.verdict >= threshold for r in results):
            return 1
    return 0


def _write(text: str, output: str | None) -> None:
    if output:
        Path(output).write_text(text if text.endswith("\n") else text + "\n", encoding="utf-8")
        print(f"report written to {output}", file=sys.stderr)
    else:
        print(text)


if __name__ == "__main__":
    raise SystemExit(main())
