"""Render a markdown draft to A4 HTML, then leave the HTML for Chrome to print.

No third-party packages. Tables, headings, lists, and fenced code are enough
for the proposal and the evaluation draft.
"""

from __future__ import annotations

import html
import re
import sys
from pathlib import Path


def blocks(text: str) -> list[str]:
    lines = text.replace("\r\n", "\n").split("\n")
    out: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("```"):
            buf = []
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                buf.append(lines[i])
                i += 1
            i += 1
            out.append("<pre>" + html.escape("\n".join(buf)) + "</pre>")
            continue
        if line.startswith("|") and i + 1 < len(lines) and re.match(r"^\|\s*-+", lines[i + 1]):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                rows.append(lines[i])
                i += 1
            cells = [[html.escape(c.strip()) for c in row.strip("|").split("|")] for row in rows]
            head, body = cells[0], cells[2:]
            thead = "".join(f"<th>{c}</th>" for c in head)
            body_html = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in row) + "</tr>" for row in body)
            out.append(f"<table><thead><tr>{thead}</tr></thead><tbody>{body_html}</tbody></table>")
            continue
        if line.startswith("#"):
            level = len(line) - len(line.lstrip("#"))
            level = min(level, 4)
            out.append(f"<h{level}>{html.escape(line[level:].strip())}</h{level}>")
            i += 1
            continue
        if re.match(r"^(\d+\.|-)\s+", line):
            items = []
            ordered = bool(re.match(r"^\d+\.", line))
            while i < len(lines) and re.match(r"^(\d+\.|-)\s+", lines[i]):
                items.append(re.sub(r"^(\d+\.|-)\s+", "", lines[i]))
                i += 1
            tag = "ol" if ordered else "ul"
            lis = "".join(f"<li>{inline(item)}</li>" for item in items)
            out.append(f"<{tag}>{lis}</{tag}>")
            continue
        if not line.strip():
            i += 1
            continue
        para = [line]
        i += 1
        while i < len(lines) and lines[i].strip() and not lines[i].startswith(("#", "|", "```", "- ")) and not re.match(r"^\d+\.\s+", lines[i]):
            para.append(lines[i])
            i += 1
        out.append("<p>" + inline(" ".join(para)) + "</p>")
    return out


def inline(text: str) -> str:
    escaped = html.escape(text)
    escaped = re.sub(r"`([^`]+)`", r"<code>\1</code>", escaped)
    escaped = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", escaped)
    return escaped


def main() -> None:
    src = Path(sys.argv[1])
    dest = Path(sys.argv[2])
    body = "\n".join(blocks(src.read_text(encoding="utf-8")))
    dest.write_text(
        """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<style>
@page { size: A4; margin: 16mm; }
html, body { font-family: "Times New Roman", Times, serif; font-size: 11pt; line-height: 1.35; color: #111; }
h1 { font-size: 16pt; } h2 { font-size: 13pt; } h3, h4 { font-size: 11pt; }
code, pre { font-family: Consolas, monospace; font-size: 11pt; }
pre { white-space: pre-wrap; }
table { border-collapse: collapse; width: 100%; margin: 0.4em 0 0.8em; }
th, td { border: 1px solid #444; padding: 2px 4px; vertical-align: top; font-size: 11pt; }
</style></head><body>
"""
        + body
        + "\n</body></html>\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
