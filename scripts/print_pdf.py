"""Print a markdown file to A4 PDF with Chrome. Body is 12pt. Tables and code are 11.5pt."""

from __future__ import annotations

import html
import re
import subprocess
import sys
from pathlib import Path

CHROME = Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe")
CSS = """
@page { size: A4; margin: 14mm 14mm 14mm 14mm; }
html, body, p, li, h1, h2, h3 {
  font-family: "Times New Roman", Times, serif;
  font-size: 12pt;
  line-height: 1.25;
}
td, th, code, pre {
  font-family: "Times New Roman", Times, serif;
  font-size: 11.5pt;
  line-height: 1.25;
}
body { margin: 0; }
h1, h2, h3 { font-weight: bold; margin: 8pt 0 4pt; }
p, ul, ol, table, pre { margin: 0 0 6pt; }
table { border-collapse: collapse; width: 100%; }
td, th { border: 0.5pt solid #444; padding: 2pt 4pt; vertical-align: top; text-align: left; }
"""


def inline(text: str) -> str:
    parts = re.split(r"(`[^`]+`|\*\*[^*]+\*\*)", text)
    out = []
    for part in parts:
        if part.startswith("`") and part.endswith("`"):
            out.append("<code>" + html.escape(part[1:-1]) + "</code>")
        elif part.startswith("**") and part.endswith("**"):
            out.append("<strong>" + html.escape(part[2:-2]) + "</strong>")
        else:
            out.append(html.escape(part))
    return "".join(out)


def to_html(markdown: str) -> str:
    lines = markdown.splitlines()
    blocks: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        if line.startswith("```"):
            buf = []
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                buf.append(html.escape(lines[i]))
                i += 1
            i += 1
            blocks.append("<pre>" + "\n".join(buf) + "</pre>")
            continue
        if line.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                rows.append(lines[i])
                i += 1
            body = []
            for index, row in enumerate(rows):
                if re.match(r"^\|\s*-+", row):
                    continue
                cells = [inline(cell.strip()) for cell in row.strip("|").split("|")]
                tag = "th" if index == 0 else "td"
                body.append("<tr>" + "".join(f"<{tag}>{cell}</{tag}>" for cell in cells) + "</tr>")
            blocks.append("<table>" + "".join(body) + "</table>")
            continue
        if line.startswith("#"):
            level = len(line) - len(line.lstrip("#"))
            blocks.append(f"<h{level}>{inline(line[level:].strip())}</h{level}>")
            i += 1
            continue
        if line.startswith("- "):
            items = []
            while i < len(lines) and lines[i].startswith("- "):
                items.append("<li>" + inline(lines[i][2:]) + "</li>")
                i += 1
            blocks.append("<ul>" + "".join(items) + "</ul>")
            continue
        if re.match(r"^\d+\. ", line):
            items = []
            while i < len(lines) and re.match(r"^\d+\. ", lines[i]):
                items.append("<li>" + inline(re.sub(r"^\d+\. ", "", lines[i])) + "</li>")
                i += 1
            blocks.append("<ol>" + "".join(items) + "</ol>")
            continue
        buf = [line]
        i += 1
        while i < len(lines) and lines[i].strip() and not lines[i].startswith(("#", "|", "-", "```")) and not re.match(r"^\d+\. ", lines[i]):
            buf.append(lines[i])
            i += 1
        blocks.append("<p>" + inline(" ".join(buf)) + "</p>")
    return "<!DOCTYPE html><html><head><meta charset='utf-8'><style>" + CSS + "</style></head><body>" + "\n".join(blocks) + "</body></html>"


def inspect_pdf(path: Path) -> tuple[int, float]:
    data = path.read_bytes()
    pages = len(re.findall(rb"/Type\s*/Page(?!s)", data))
    sizes = [float(match) for match in re.findall(rb"/F\d+\s+([0-9.]+)\s+Tf", data)]
    # Chrome also writes the size as the last number before Tf in "11 Tf".
    sizes += [float(match) for match in re.findall(rb"(?<![0-9.])([0-9.]+)\s+Tf", data)]
    smallest = min(sizes) if sizes else -1
    return pages, smallest


def main(argv: list[str]) -> int:
    src = Path(argv[1])
    dst = Path(argv[2])
    html_path = dst.with_suffix(".html")
    html_path.write_text(to_html(src.read_text(encoding="utf-8")), encoding="utf-8")
    dst.unlink(missing_ok=True)
    subprocess.run(
        [
            str(CHROME),
            "--headless",
            "--disable-gpu",
            "--no-pdf-header-footer",
            f"--print-to-pdf={dst.resolve()}",
            html_path.resolve().as_uri(),
        ],
        check=True,
        capture_output=True,
    )
    pages, smallest = inspect_pdf(dst)
    print(f"{dst.name}: pages {pages}, smallest Tf {smallest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
