"""Check external links, and check that cited standards are still current.

A link is "ok", "broken" or "could not check". Only broken links fail the run,
but every link that could not be checked is printed and never counted as ok.
"""

import re
import sys
import urllib.error
import urllib.request
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from html import unescape
from pathlib import Path

from repo_policy import links, markdown_files, table_rows

# These answer only once the repository is public. Empty this list then;
# docs/going-public.md has the step.
PRIVATE_FOR_NOW = (
    "https://github.com/Jyamo/pqc-readiness-kit/",
    "https://api.scorecard.dev/projects/github.com/Jyamo/pqc-readiness-kit/",
    "https://scorecard.dev/viewer/?uri=github.com/Jyamo/pqc-readiness-kit",
)
GONE = {404, 410}
# CSRC puts this element on the page of a withdrawn publication.
WITHDRAWN = 'id="pub-withdrawn-message"'

Fetch = Callable[[str], tuple[int, str]]


def download(url: str) -> tuple[int, bytes]:
    """Return the HTTP status and body, or status 0 and a reason if there was no answer."""
    if not url.startswith(("https://", "http://127.0.0.1:")):
        return 0, b"not an https link"
    request = urllib.request.Request(url, headers={"User-Agent": "link-check"})  # noqa: S310
    for _ in range(2):
        try:
            with urllib.request.urlopen(request, timeout=15) as response:  # noqa: S310
                return response.status, response.read()
        except urllib.error.HTTPError as error:
            return error.code, b""
        except OSError as error:
            reason = str(error)
    return 0, reason.encode()


def fetch(url: str) -> tuple[int, str]:
    status, body = download(url)
    return status, body.decode("utf-8", errors="replace")


def plain(text: str) -> str:
    return " ".join(unescape(re.sub(r"<[^>]+>", " ", text)).split())


def check_link(url: str, get: Fetch = fetch) -> tuple[str, str]:
    if url.startswith(PRIVATE_FOR_NOW):
        return "could not check", "not reachable until the repository is public"
    page, _, anchor = url.partition("#")
    status, body = get(page)
    if status in GONE:
        return "broken", f"HTTP {status}"
    if status != 200:
        return "could not check", f"HTTP {status}" if status else body
    if anchor and not re.search(
        rf"""(?:id|name)=["']?(?:user-content-)?{re.escape(anchor)}\b""", body
    ):
        return "broken", f"no anchor #{anchor}"
    return "ok", ""


def check_source(row: list[str], get: Fetch = fetch) -> tuple[str, str]:
    """Compare one row of the 'Read directly' table with the publisher's page."""
    _, title, edition, page = row
    status, body = get(links(page)[0])
    if status in GONE:
        return "broken", f"HTTP {status}"
    if status != 200:
        return "could not check", f"HTTP {status}" if status else body
    if WITHDRAWN in body:
        return "broken", "withdrawn by NIST"
    text = plain(body)
    missing = [value for value in (title, edition) if value not in text]
    return ("broken", f"page no longer says {missing}") if missing else ("ok", "")


def source_rows(text: str) -> list[list[str]]:
    section = text.split("## Read directly")[1].split("\n## ")[0]
    return table_rows(section)[2:]


def exit_code(results: list[tuple[str, str]]) -> int:
    """Fail on any broken link, and also if nothing at all could be checked."""
    states = [state for state, _ in results]
    return 1 if "broken" in states or "ok" not in states else 0


def main(root: Path) -> int:
    urls = sorted(
        {
            link
            for path in markdown_files(root)
            for link in links(path.read_text(encoding="utf-8"))
            if re.match(r"[a-z]+:", link)
        }
    )
    sources = source_rows((root / "docs/sources.md").read_text(encoding="utf-8"))
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = [*pool.map(check_link, urls), *pool.map(check_source, sources)]
    names = [*urls, *(f"source {row[0]}" for row in sources)]
    for name, (state, detail) in zip(names, results, strict=True):
        print(f"{state:15}  {name}" + (f"  ({detail})" if detail else ""))
    return exit_code(results)


if __name__ == "__main__":
    sys.exit(main(Path(__file__).resolve().parent.parent))
