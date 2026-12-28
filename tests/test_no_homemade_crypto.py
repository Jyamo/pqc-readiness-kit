from pathlib import Path

import no_homemade_crypto
import pytest

ROOT = Path(__file__).parent.parent


@pytest.mark.parametrize(
    "code",
    [
        "state = [0x6A09E667, 0xBB67AE85]",
        "Q = 3329",
        "Q = 8380417",
        f"P = {2**255 - 19}",
        "SBOX = (0x63, 0x7C, 0x77, 0x7B, 0xF2)",
        "c = pow(m, e, n)",
        "c = pow(m, e, mod=n)",
        "def _ntt(values): ...",
    ],
)
def test_planted_primitive_is_reported(code):
    assert no_homemade_crypto.check_source("planted.py", code)


@pytest.mark.parametrize(
    "code",
    [
        "size = pow(2, 10)",
        "key = mlkem.MLKEM768PrivateKey.generate()",
        "digest = hashlib.sha256(data).hexdigest()",
        "ports = [80, 443, 8443, 22]",
        "algorithm = 'ML-KEM-768'",
    ],
)
def test_ordinary_code_is_not_reported(code):
    assert no_homemade_crypto.check_source("ordinary.py", code) == []


def test_this_repository_has_no_findings():
    assert no_homemade_crypto.check_repository(ROOT) == []


def test_files_in_the_scanned_folders_are_read(tmp_path):
    (tmp_path / "src/kit").mkdir(parents=True)
    (tmp_path / "src/kit/bad.py").write_text("c = pow(m, e, n)", encoding="utf-8")
    assert no_homemade_crypto.check_repository(tmp_path)
