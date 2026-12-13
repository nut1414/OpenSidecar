# Research report source

`report.html` is the source of `docs/OpenSidecar-Research.pdf`. The report is
rendered with a local Chromium browser (Chrome or Edge) in headless mode, so the
build needs no LaTeX or PDF toolchain.

```powershell
python .\docs\research-report\build_research_pdf.py
```

The script:

1. finds Chrome or Edge (or takes `--browser <path>`),
2. prints `report.html` to A4 with `--no-pdf-header-footer`,
3. sets the PDF title, author, subject and keywords when PyMuPDF is installed.

If PyMuPDF is missing the PDF is still written; only the metadata step is
skipped.

## Editing

- One `<section class="page">` is one A4 page. The page is a fixed 794 × 1123 px
  box with `overflow:hidden`, so text that does not fit is clipped instead of
  spilling. Check the rendered pages after every text change.
- Header, footer, page number and section tag are plain HTML inside each page.
- Colours follow the brand tokens: `#084653` teal, `#ff6c4b` coral, `#faf5ee`
  cream. Headings use Segoe UI with the bundled fallbacks.
- `assets/cover-setup.jpg` (concept illustration) and
  `assets/opensidecar-full-color.svg` / `opensidecar-wordmark-white.svg` come
  from the brand kit; keep their aspect ratios. The cover illustration is a
  concept render, not a screenshot of a live session, and the cover says so.
- Body text is deliberately compact: code blocks are 10.6 px Consolas and tables
  11.9–12.6 px. Long commands wrap with `pre-wrap`.

## Verify a build

```python
import pymupdf
d = pymupdf.open("docs/OpenSidecar-Research.pdf")
print(d.page_count, d.metadata["title"])
for i, page in enumerate(d):
    low = [b for b in page.get_text("blocks") if b[3] > 1060]
    if low:
        print("possible overflow on page", i + 1)
```

A clean build has 13 pages, the title `OpenSidecar | A Windows desktop on iPad
over USB`, and no text blocks below the footer line.

When the PDF changes, copy it to the three consumers: the website
(`OpenSidecar-website/assets/`), the offline kit (`OpenSidecar-Research/Windows-x64/docs/`)
and the source archive (`OpenSidecar-Research/OpenSidecar/docs/`).
