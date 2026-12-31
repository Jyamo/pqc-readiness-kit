"""Walk a folder and give each file to the detectors.

Files are untrusted. They are read and parsed, never imported or run. Links are
not followed, large files are skipped, and everything that was not analysed is
listed in the result, so that a gap is never silent.
"""

import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

from . import config, dependencies, keys, patterns, python_source
from .model import Finding

MAX_BYTES = 5 * 1024 * 1024
SKIPPED_FOLDERS = {".git"}
DETECTORS = (keys, config, python_source, patterns, dependencies)


@dataclass
class Scan:
    findings: list[Finding] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)  # file, reason
    no_detector: list[str] = field(default_factory=list)
    files: int = 0


def printable(name: str) -> str:
    """File names are untrusted too: escape control characters and invalid text."""
    name = name.encode("utf-8", "backslashreplace").decode()
    return "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in name)


def read(path: Path) -> tuple[bytes, str]:
    """Return the content, or a reason for not reading it."""
    try:
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            return b"", "symbolic link, not followed"
        if not stat.S_ISREG(info.st_mode):
            return b"", "not a regular file"
        with path.open("rb") as handle:
            data = handle.read(MAX_BYTES + 1)
    except OSError as error:
        return b"", f"could not be read: {error.strerror}"
    return (b"", f"larger than {MAX_BYTES} bytes") if len(data) > MAX_BYTES else (data, "")


def scan(root: Path) -> Scan:
    if not root.is_dir():
        raise NotADirectoryError(root)
    result = Scan()
    for folder, folders, names in os.walk(root, followlinks=False):
        links = [name for name in folders if (Path(folder) / name).is_symlink()]
        folders[:] = sorted(set(folders) - SKIPPED_FOLDERS - set(links))
        for name in sorted([*names, *links]):
            path = Path(folder) / name
            _scan_file(printable(path.relative_to(root).as_posix()), path, result)
    result.findings.sort(key=lambda f: (f.file, f.line or 0, f.use, f.algorithm or ""))
    return result


def _scan_file(file: str, path: Path, result: Scan) -> None:
    result.files += 1
    data, reason = read(path)
    if reason:
        result.skipped.append((file, reason))
        return
    handled = False
    for detector in DETECTORS:
        try:
            found = detector.detect(file, data)
        except Exception as error:  # one bad file must not hide the rest of the scan
            result.skipped.append((file, f"{detector.__name__} failed: {type(error).__name__}"))
            handled = True
            continue
        if found is not None:
            handled = True
            result.findings += set(found)  # two servers can inherit the same line
    if not handled:
        result.no_detector.append(file)
