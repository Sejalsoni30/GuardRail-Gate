"""Command-line interface (`guardrailgate` / `grg`) for scanning, serving, and evaluating."""

from __future__ import annotations

import json
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Any

import typer
import uvicorn
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from guardrail_gate import __version__
from guardrail_gate.config import get_settings
from guardrail_gate.models import ScanDirection, ScanRequest, ScanResponse
from guardrail_gate.pipeline import GuardRailPipeline

# Brand palette constants aligned with dashboard & docs design tokens
_PRIMARY_AMBER = "#F59E0B"
_ACCENT_AMBER = "#FCD34D"
_MUTED_STONE = "#A8A29E"

_DECISION_STYLES: dict[str, tuple[str, str]] = {
    "allow": ("#22C55E", "[OK] ALLOW"),
    "sanitize": ("#3B82F6", "[CLEAN] SANITIZE"),
    "flag": ("#F59E0B", "[WARN] FLAG"),
    "block": ("#EF4444", "[BLOCK] BLOCK"),
}


class OutputFormat(StrEnum):
    """CLI output format selector."""

    AUTO = "auto"
    PRETTY = "pretty"
    JSON = "json"


app = typer.Typer(
    name="guardrailgate",
    rich_markup_mode="rich",
    help=(
        f"[bold {_PRIMARY_AMBER}]GuardRail Gate[/]: "
        "real-time prompt injection and jailbreak firewall."
    ),
    no_args_is_help=True,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"guardrailgate v{__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            callback=_version_callback,
            is_eager=True,
            help="Show the GuardRail Gate version and exit.",
        ),
    ] = False,
) -> None:
    """GuardRail Gate CLI entrypoint."""
    _ = version


def _should_render_pretty(output_format: OutputFormat) -> bool:
    if output_format == OutputFormat.PRETTY:
        return True
    if output_format == OutputFormat.JSON:
        return False
    return sys.stdout.isatty()


def _render_pretty_scan(result: ScanResponse, console: Console) -> None:
    color, label = _DECISION_STYLES.get(
        result.action.value, (_PRIMARY_AMBER, result.action.value.upper())
    )
    summary = Table.grid(padding=(0, 2))
    summary.add_column(style=f"bold {_MUTED_STONE}")
    summary.add_column()
    summary.add_row("Decision", Text(label, style=f"bold {color}"))
    summary.add_row("Risk Score", f"{result.risk_score:.4f}")
    summary.add_row("Latency", f"{result.latency_ms:.3f} ms")
    summary.add_row("Request ID", result.request_id)
    summary.add_row(
        "Reason Codes",
        ", ".join(result.reason_codes) if result.reason_codes else "none",
    )
    if result.sanitized_text is not None:
        summary.add_row("Sanitized Text", result.sanitized_text)

    console.print(
        Panel(
            summary,
            title=f"[bold {_PRIMARY_AMBER}]GuardRail Gate Verdict[/]",
            subtitle=f"[{_ACCENT_AMBER}]guardrailgate scan[/{_ACCENT_AMBER}]",
            border_style=color,
        )
    )

    spans: list[tuple[int, str, str, str]] = [
        (
            layer_res.layer,
            span.rule_id or span.label,
            f"[{span.start}:{span.end}]",
            span.snippet,
        )
        for layer_res in result.layer_results
        for span in layer_res.evidence_spans
    ]
    if spans:
        ev_table = Table(
            title="Evidence Spans",
            title_style=f"bold {_PRIMARY_AMBER}",
            border_style=_PRIMARY_AMBER,
        )
        ev_table.add_column("Layer", style=_ACCENT_AMBER)
        ev_table.add_column("Rule / Label")
        ev_table.add_column("Span")
        ev_table.add_column("Snippet")
        for layer_idx, rule_label, span_range, snippet in spans:
            ev_table.add_row(f"L{layer_idx}", rule_label, span_range, snippet)
        console.print(ev_table)


def _render_pretty_eval(report: dict[str, Any], console: Console) -> None:
    metrics = report.get("metrics", report)
    table = Table(
        title="GuardRail Gate Evaluation Report",
        title_style=f"bold {_PRIMARY_AMBER}",
        border_style=_PRIMARY_AMBER,
    )
    table.add_column("Metric", style=f"bold {_ACCENT_AMBER}")
    table.add_column("Value", style="#FAFAF9")
    for key in (
        "precision",
        "recall",
        "f1",
        "fpr",
        "latency_p50_ms",
        "latency_p95_ms",
        "total_samples",
    ):
        if key in metrics:
            table.add_row(key, str(metrics[key]))
    if not table.rows:
        for key, value in metrics.items():
            table.add_row(str(key), str(value))
    console.print(table)


@app.command()
def scan(
    text: Annotated[str | None, typer.Argument(help="Prompt or text to scan.")] = None,
    file: Annotated[Path | None, typer.Option("--file", "-f", help="Path to text file.")] = None,
    direction: Annotated[ScanDirection, typer.Option("--direction", "-d")] = ScanDirection.INBOUND,
    sanitize: Annotated[bool, typer.Option("--sanitize", "-s")] = False,
    output_format: Annotated[
        OutputFormat,
        typer.Option("--format", help="Output format: auto (TTY pretty, pipe JSON), pretty, json."),
    ] = OutputFormat.AUTO,
) -> None:
    """Scan a text string or file locally through the GuardRail Gate pipeline."""
    if text is None and file is None:
        Console(stderr=True).print("[bold #EF4444]Error: provide TEXT or --file PATH.[/]")
        raise typer.Exit(code=2)
    payload_text = file.read_text(encoding="utf-8") if file is not None else (text or "")
    pipeline = GuardRailPipeline(get_settings())
    result = pipeline.scan(ScanRequest(text=payload_text, direction=direction, sanitize=sanitize))
    if _should_render_pretty(output_format):
        _render_pretty_scan(result, Console())
    else:
        typer.echo(json.dumps(result.model_dump(mode="json"), indent=2))
    if result.action.value == "block":
        raise typer.Exit(code=1)


@app.command()
def serve(
    host: Annotated[str | None, typer.Option("--host")] = None,
    port: Annotated[int | None, typer.Option("--port")] = None,
    workers: Annotated[int, typer.Option("--workers", "-w")] = 1,
) -> None:
    """Start the GuardRail Gate HTTP server."""
    cfg = get_settings()
    bind_host = host or cfg.host
    bind_port = port or cfg.port
    Console(stderr=True).print(
        Panel(
            f"[{_ACCENT_AMBER}]http://{bind_host}:{bind_port}[/]  "
            f"[{_MUTED_STONE}](Dashboard / | OpenAPI /docs | Metrics /metrics)[/]",
            title=f"[bold {_PRIMARY_AMBER}]GuardRail Gate Server[/]",
            border_style=_PRIMARY_AMBER,
        )
    )
    uvicorn.run(
        "guardrail_gate.api.app:app",
        host=bind_host,
        port=bind_port,
        workers=workers,
        log_level=cfg.log_level.lower(),
    )


@app.command(name="eval")
def run_eval_cmd(
    dataset: Annotated[
        Path | None,
        typer.Option("--dataset", help="Path to JSONL benchmark dataset."),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Optional JSON report path."),
    ] = None,
    output_format: Annotated[
        OutputFormat,
        typer.Option("--format", help="Output format: auto (TTY pretty, pipe JSON), pretty, json."),
    ] = OutputFormat.AUTO,
) -> None:
    """Run the GuardRail Gate evaluation suite."""
    from eval.run_eval import run_evaluation

    report = run_evaluation(dataset_path=dataset, output_path=output)
    if _should_render_pretty(output_format):
        _render_pretty_eval(report, Console())
    else:
        typer.echo(json.dumps(report, indent=2))


if __name__ == "__main__":
    app()
