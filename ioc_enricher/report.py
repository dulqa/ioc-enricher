"""Render enrichment results as a console table, JSON, CSV or a ticket-ready Markdown report."""

from __future__ import annotations

import csv
import io
import json
from collections import Counter
from collections.abc import Sequence
from datetime import datetime, timezone

from . import __version__
from .models import EnrichmentResult, Verdict

_COLORS = {
    Verdict.MALICIOUS: "\033[1;31m",
    Verdict.SUSPICIOUS: "\033[1;33m",
    Verdict.CLEAN: "\033[32m",
    Verdict.UNKNOWN: "\033[90m",
}
_RESET = "\033[0m"


def _label(verdict: Verdict, color: bool) -> str:
    text = verdict.name
    return f"{_COLORS[verdict]}{text}{_RESET}" if color else text


def _counts(results: Sequence[EnrichmentResult]) -> Counter[Verdict]:
    return Counter(r.verdict for r in results)


def render_table(results: Sequence[EnrichmentResult], color: bool = False) -> str:
    if not results:
        return "No IOCs to report."
    ioc_width = min(max(len(r.ioc.value) for r in results), 60)
    provider_width = max(
        [len(p.provider) for r in results for p in r.results] + [len("Provider")]
    )
    lines = [f"{'IOC':<{ioc_width}}  {'TYPE':<7}  VERDICT", "-" * (ioc_width + 22)]
    for res in results:
        value = res.ioc.value if len(res.ioc.value) <= 60 else res.ioc.value[:57] + "..."
        lines.append(f"{value:<{ioc_width}}  {res.ioc.type.value:<7}  {_label(res.verdict, color)}")
        if res.note:
            lines.append(f"    {res.note}")
        for p in res.results:
            status = "ERROR" if not p.ok else p.verdict.name
            text = p.error if not p.ok else p.summary
            cached = " (cached)" if p.cached else ""
            lines.append(f"    - {p.provider:<{provider_width}}  {status:<10}  {text}{cached}")
        lines.append("")
    counts = _counts(results)
    lines.append(
        f"Total: {len(results)} | malicious: {counts[Verdict.MALICIOUS]} | "
        f"suspicious: {counts[Verdict.SUSPICIOUS]} | clean: {counts[Verdict.CLEAN]} | "
        f"unknown: {counts[Verdict.UNKNOWN]}"
    )
    return "\n".join(lines)


def render_json(results: Sequence[EnrichmentResult]) -> str:
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tool": f"ioc-enricher {__version__}",
        "results": [r.to_dict() for r in results],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_csv(results: Sequence[EnrichmentResult]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["ioc", "type", "verdict", "provider", "provider_verdict", "summary", "link"])
    for res in results:
        if not res.results:
            writer.writerow([res.ioc.value, res.ioc.type.value, res.verdict.name, "", "", res.note or "", ""])
        for p in res.results:
            status = "ERROR" if not p.ok else p.verdict.name
            writer.writerow(
                [res.ioc.value, res.ioc.type.value, res.verdict.name, p.provider, status,
                 p.error or p.summary, p.link or ""]
            )
    return buffer.getvalue()


def _md_escape(text: str) -> str:
    return text.replace("|", "\\|")


def render_markdown(results: Sequence[EnrichmentResult]) -> str:
    """A compact report that can be pasted straight into a ticket or an incident timeline."""
    providers = list(dict.fromkeys(p.provider for r in results for p in r.results))
    counts = _counts(results)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    out = [
        "# IOC Enrichment Report",
        "",
        f"Generated {now} by ioc-enricher {__version__}",
        "",
        f"**{len(results)} IOCs** - malicious: **{counts[Verdict.MALICIOUS]}**, "
        f"suspicious: **{counts[Verdict.SUSPICIOUS]}**, clean: {counts[Verdict.CLEAN]}, "
        f"unknown: {counts[Verdict.UNKNOWN]}",
        "",
        "| IOC | Type | Verdict | " + " | ".join(providers) + " |",
        "|---|---|---|" + "---|" * len(providers),
    ]
    ordered = sorted(results, key=lambda r: r.verdict, reverse=True)
    for res in ordered:
        cells = []
        for name in providers:
            p = res.result_for(name)
            if p is None:
                cells.append("-")
            elif not p.ok:
                cells.append(f"error: {_md_escape(p.error or '')}")
            else:
                text = _md_escape(p.summary)
                cells.append(f"[{text}]({p.link})" if p.link else text)
        verdict = f"**{res.verdict.name}**" if res.verdict >= Verdict.SUSPICIOUS else res.verdict.name
        if res.note:
            verdict += f" ({res.note})"
        out.append(
            f"| `{_md_escape(res.ioc.value)}` | {res.ioc.type.value} | {verdict} | " + " | ".join(cells) + " |"
        )
    return "\n".join(out) + "\n"


RENDERERS = {"json": render_json, "csv": render_csv, "md": render_markdown}


def render(results: Sequence[EnrichmentResult], fmt: str, color: bool = False) -> str:
    if fmt == "table":
        return render_table(results, color=color)
    return RENDERERS[fmt](results)
