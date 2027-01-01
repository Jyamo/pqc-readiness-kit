"""Check cited section numbers, titles and mappings against the documents themselves.

Like the link check, a document that does not answer is "could not check", never "ok".
"""

import io
import re
import sys
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from check_links import download, exit_code
from pypdf import PdfReader
from pypdf.errors import PyPdfError
from repo_policy import markdown_files, table_rows

NIST = "https://nvlpubs.nist.gov/nistpubs"
DOCUMENTS = {
    "FIPS 203": f"{NIST}/FIPS/NIST.FIPS.203.pdf",
    "IR 8547": f"{NIST}/ir/2026/NIST.IR.8547.pdf",
    "SP 800-227": f"{NIST}/SpecialPublications/NIST.SP.800-227.pdf",
    "CSWP 39-upd1": f"{NIST}/CSWP/NIST.CSWP.39-upd1.pdf",
    "CSWP 48": f"{NIST}/CSWP/NIST.CSWP.48.ipd.pdf",
    "RFC 10024": "https://www.rfc-editor.org/rfc/rfc10024.txt",
}
CITED = re.compile(rf"({'|'.join(map(re.escape, DOCUMENTS))}), section (\d+(?:\.\d+)*)")
# How each tool's row starts in CSWP 48: its name, then the start of its description.
ROW_STARTS = {
    "Cryptographic Data Collection Tools": "Sensors",
    "Cryptographic Inventory Tools": "Products",
    "Cryptographic Analytics Tools": "Products",
    "Certificate Discovery and Management Tools": "Certificate",
    "Quantum-Ready Algorithm Implementations": "PQC",
    "Quantum-Ready Cryptographic Service Implementations": "Post",
    "Quantum-Ready Integration Tools": "Post",
}

Get = Callable[[str], tuple[int, bytes]]


def read(url: str, get: Get = download) -> str | None:
    """The document as one line of text, or None if it could not be read."""
    status, body = get(url)
    if status != 200:
        return None
    if not url.endswith(".pdf"):
        return " ".join(body.decode("utf-8", errors="replace").split())
    try:
        pages = [page.extract_text() for page in PdfReader(io.BytesIO(body)).pages]
    except PyPdfError:
        return None
    return " ".join(" ".join(pages).split())


def has_section(document: str, number: str, title: str = "") -> bool:
    """With no title, any capitalised heading with that number is accepted."""
    heading = re.escape(title) if title else "[A-Z]"
    return bool(re.search(rf"(?<![\d.]){re.escape(number)}\.? {heading}", document))


def supports(document: str, tool: str, control: str) -> bool:
    """Whether the draft says that this type of tool supports this control."""
    start = "|".join(f"{name}.{{0,40}}?{word}" for name, word in ROW_STARTS.items())
    parts = re.split(rf"(?i:(?={start}))", document)
    family, _, number = control.rpartition("-")  # the PDF may break the line after the hyphen
    statement = re.compile(rf"Supports \([a-z ]+\) {re.escape(family)}- ?{number}:")
    return any(p.lower().startswith(tool.lower()) and statement.search(p) for p in parts)


def rows(text: str, heading: str) -> list[list[str]]:
    return table_rows(text.split(f"## {heading}\n")[1].split("\n## ")[0])[2:]


def claims(root: Path) -> list[tuple[str, str, Callable[[str], bool]]]:
    """(document, what is claimed, how to check it)"""
    crosswalk = (root / "docs/crosswalk.md").read_text(encoding="utf-8")
    found = {}
    for source, section, *_ in rows(crosswalk, "Post-quantum guidance"):
        number, _, title = section.partition(" ")
        if number[0].isdigit():
            found[source, section] = lambda text, n=number, t=title: has_section(text, n, t)
    for _, tool, *controls, _ in rows(crosswalk, "Security frameworks"):
        for control in controls:
            found["CSWP 48", f"{tool} supports {control}"] = lambda text, t=tool, c=control: (
                supports(text, t, c)
            )
    for path in markdown_files(root):
        text = " ".join(path.read_text(encoding="utf-8").split())
        for source, number in CITED.findall(text):
            found[source, f"section {number}"] = lambda text, n=number: has_section(text, n)
    return [(source, claim, check) for (source, claim), check in sorted(found.items())]


def main(root: Path, get: Get = download) -> int:
    with ThreadPoolExecutor() as pool:
        texts = dict(
            zip(DOCUMENTS, pool.map(lambda url: read(url, get), DOCUMENTS.values()), strict=True)
        )
    results = []
    for source, claim, check in claims(root):
        text = texts[source]
        state = "could not check" if text is None else "ok" if check(text) else "broken"
        results.append((state, ""))
        print(f"{state:15}  {source}: {claim}")
    return exit_code(results)


if __name__ == "__main__":
    sys.exit(main(Path(__file__).resolve().parent.parent))
