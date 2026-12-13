#!/usr/bin/env python3
"""Render docs/research-report/report.html to docs/OpenSidecar-Research.pdf.

Uses a locally installed Chromium browser (Chrome or Edge) in headless mode, so
the report is reproducible without a LaTeX or PDF toolchain. If PyMuPDF is
available the document metadata is set afterwards; otherwise the PDF is still
valid and the metadata step is skipped.

Usage:
    python docs/research-report/build_research_pdf.py [--output PATH] [--browser PATH]

Exit codes:
    0  PDF written
    2  no Chromium browser found
    3  the browser did not produce a PDF
"""

from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SOURCE = HERE / "report.html"
DEFAULT_OUTPUT = ROOT / "docs" / "OpenSidecar-Research.pdf"

TITLE = "OpenSidecar | A Windows desktop on iPad over USB"
SUBJECT = "Interoperability research and the full Windows + macOS reproduction path"
AUTHOR = "OpenSidecar"
KEYWORDS = "Sidecar, iPad, Windows 11, USB, NCM, reproducibility"

CANDIDATES = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
    "microsoft-edge",
]


def find_browser(explicit: str | None) -> str | None:
    if explicit:
        path = Path(explicit).expanduser()
        return str(path) if path.is_file() else None
    for candidate in CANDIDATES:
        if os.path.isabs(candidate) or os.sep in candidate:
            if Path(candidate).is_file():
                return candidate
        else:
            found = shutil.which(candidate)
            if found:
                return found
    return None


def render(browser: str, output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        output.unlink()
    command = [
        browser,
        "--headless=new",
        "--disable-gpu",
        "--no-sandbox",
        "--no-pdf-header-footer",
        "--disable-extensions",
        "--run-all-compositor-stages-before-draw",
        "--virtual-time-budget=2000",
        f"--print-to-pdf={output}",
        SOURCE.resolve().as_uri(),
    ]
    result = subprocess.run(command, capture_output=True, text=True, timeout=180)
    if not output.is_file() or output.stat().st_size == 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise RuntimeError(f"the browser did not write a PDF (exit {result.returncode}). {detail}")


HEADINGS = [
    "Three flows share one USB link",
    "The session, step by step",
    "What counts as a working display?",
    "What users actually experience",
    "Reproduce it on your own hardware",
    "Build the host on Windows",
    "Make the identity clone on macOS",
    "What the capture produces",
    "Where the identity goes",
    "Import the clone and build the display profile",
    "Bind the driver and open the session",
    "What it does not do, and how to leave cleanly",
]


def finish(path: Path) -> bool:
    """Set metadata and a bookmark outline. Returns False when PyMuPDF is absent."""
    try:
        import pymupdf  # type: ignore
    except ImportError:
        return False
    with pymupdf.open(path) as document:
        document.set_metadata(
            {
                "title": TITLE,
                "author": AUTHOR,
                "subject": SUBJECT,
                "keywords": KEYWORDS,
                "creator": "docs/research-report/build_research_pdf.py",
            }
        )
        outline = [[1, "Cover", 1]]
        for heading in HEADINGS:
            wanted = " ".join(heading.lower().split())
            page = next(
                (i + 1 for i, page in enumerate(document) if wanted in " ".join(page.get_text().lower().split())),
                None,
            )
            if page:
                outline.append([1, heading, page])
        if len(outline) > 1:
            document.set_toc(outline)
        temporary = path.with_suffix(".tmp.pdf")
        document.save(temporary, garbage=4, deflate=True)
    temporary.replace(path)
    return True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--browser", help="path to chrome or msedge")
    args = parser.parse_args()

    if not SOURCE.is_file():
        print(f"Missing source: {SOURCE}", file=sys.stderr)
        return 1
    browser = find_browser(args.browser)
    if not browser:
        print("No Chromium browser found. Install Google Chrome or Microsoft Edge, or pass --browser.", file=sys.stderr)
        return 2
    output = args.output.expanduser().resolve()
    try:
        render(browser, output)
    except Exception as error:  # noqa: BLE001 - report the browser failure verbatim
        print(f"Render failed: {error}", file=sys.stderr)
        return 3

    size = output.stat().st_size
    print(f"Wrote {output} ({size / 1024:.0f} KB) with {Path(browser).name}")
    print("Metadata and bookmarks set with PyMuPDF." if finish(output) else "PyMuPDF not installed; metadata unchanged.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
