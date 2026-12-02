"""``ztbroker-audit``: verify, export, and read the audit log.

The verify command is what ``sentinel audit test`` runs. It exits 0 only when
every record's hash and HMAC match and, if a head file is present, the tail
has not been truncated.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click

from ztbroker.auditlog import export_ecs, render_view, verify


@click.group()
def main() -> None:
    """Check and export a ztbroker audit log."""


@main.command("verify")
@click.argument("log", type=click.Path(dir_okay=False, path_type=Path))
def verify_cmd(log: Path) -> None:
    """Exit 0 if LOG is intact. Otherwise print the first bad record and exit 1."""

    ok, message = verify(log)
    click.echo(message)
    sys.exit(0 if ok else 1)


@main.command("export")
@click.argument("log", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--out", type=click.Path(dir_okay=False, path_type=Path), default=None)
def export_cmd(log: Path, out: Path | None) -> None:
    """Write an ECS-like JSON array for a SIEM."""

    payload = json.dumps(export_ecs(log), indent=2)
    if out is None:
        click.echo(payload)
    else:
        out.write_text(payload, encoding="utf-8")
        click.echo(f"wrote {out}")


@main.command("view")
@click.argument("log", type=click.Path(exists=True, dir_okay=False, path_type=Path))
def view_cmd(log: Path) -> None:
    """Print a short human reading of the log."""

    click.echo(render_view(log))


if __name__ == "__main__":
    main()
