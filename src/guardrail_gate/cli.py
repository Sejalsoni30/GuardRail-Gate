"""Command-line interface (`guardrailgate` / `grg`) for scanning, serving, and evaluating."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer
import uvicorn

from guardrail_gate.config import get_settings
from guardrail_gate.models import ScanDirection, ScanRequest
from guardrail_gate.pipeline import GuardRailPipeline

app = typer.Typer(
    name="guardrailgate",
    help="GuardRail Gate: real-time prompt injection and jailbreak firewall.",
    no_args_is_help=True,
)


@app.command()
def scan(
    text: Annotated[str | None, typer.Argument(help="Prompt or text to scan.")] = None,
    file: Annotated[Path | None, typer.Option("--file", "-f", help="Path to text file.")] = None,
    direction: Annotated[ScanDirection, typer.Option("--direction", "-d")] = ScanDirection.INBOUND,
    sanitize: Annotated[bool, typer.Option("--sanitize", "-s")] = False,
) -> None:
    """Scan a text string or file locally through the GuardRail Gate pipeline."""
    if text is None and file is None:
        typer.echo("Error: provide TEXT or --file PATH.", err=True)
        raise typer.Exit(code=2)
    payload_text = file.read_text(encoding="utf-8") if file is not None else (text or "")
    pipeline = GuardRailPipeline(get_settings())
    result = pipeline.scan(ScanRequest(text=payload_text, direction=direction, sanitize=sanitize))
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
    uvicorn.run(
        "guardrail_gate.api.app:app",
        host=host or cfg.host,
        port=port or cfg.port,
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
) -> None:
    """Run the GuardRail Gate evaluation suite."""
    from eval.run_eval import run_evaluation

    report = run_evaluation(dataset_path=dataset, output_path=output)
    typer.echo(json.dumps(report, indent=2))


if __name__ == "__main__":
    app()
