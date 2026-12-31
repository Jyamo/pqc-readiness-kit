"""Keep the kit's extract of NIST's algorithm transition schedule up to date.

python tools/nist_schedule.py          fetch NIST's data and rewrite the extract
python tools/nist_schedule.py --check  fail if NIST's data no longer matches it

Only identifiers, statuses and dates are kept, never NIST's text. If NIST's site
does not answer, --check says "could not check" and does not fail.
"""

import json
import sys
from pathlib import Path

from check_links import fetch

ROOT = Path(__file__).resolve().parent.parent
EXTRACT = ROOT / "src/pqc_readiness/nist_schedule.json"
URL = "https://csrc.nist.gov/csrc/media/Projects/crypto-transitions/data/crypto-status.json"
KEX, SIGN = "ke-initiate", "sign"

# The kit's name for a row: NIST's record, the use, and the parameters to look up.
ROWS = {
    "key-establishment/RSA-PKCS1v1.5": ("rsa-ke-nonconforming", KEX, {}),
    "key-establishment/RSA-OAEP": ("rsa-oaep", KEX, {"modulus_bits": 2048}),
    "key-establishment/RSA-small": ("rsa-oaep", KEX, {"modulus_bits": 1024}),
    "key-establishment/EC-P-256": ("ecdh", KEX, {"curve": "P-256"}),
    "key-establishment/EC-P-384": ("ecdh", KEX, {"curve": "P-384"}),
    "key-establishment/EC-P-521": ("ecdh", KEX, {"curve": "P-521"}),
    "key-establishment/FFDH": (
        "ffdh",
        KEX,
        {"p_bits": 2048, "domain_parameters": "safe-prime"},
    ),
    "key-establishment/FFDH-small": (
        "ffdh",
        KEX,
        {"p_bits": 1024, "domain_parameters": "safe-prime"},
    ),
    "signature/RSA": ("rsassa-pkcs1-v1_5", SIGN, {"modulus_bits": 2048}),
    "signature/RSA-small": ("rsassa-pkcs1-v1_5", SIGN, {"modulus_bits": 1024}),
    "signature/EC-P-256": ("ecdsa", SIGN, {"curve": "P-256"}),
    "signature/EC-P-384": ("ecdsa", SIGN, {"curve": "P-384"}),
    "signature/EC-P-521": ("ecdsa", SIGN, {"curve": "P-521"}),
    "signature/Ed25519": ("eddsa", SIGN, {"curve": "edwards25519"}),
    "signature/Ed448": ("eddsa", SIGN, {"curve": "edwards448"}),
    "signature/DSA": ("dsa", SIGN, {}),
}


def applies(allowed: list | dict, value: str | int) -> bool:
    if isinstance(allowed, list):
        return value in allowed
    tests = {
        "gte": lambda limit: value >= limit,
        "gt": lambda limit: value > limit,
        "lte": lambda limit: value <= limit,
        "lt": lambda limit: value < limit,
    }
    return all(tests[name](limit) for name, limit in allowed.items())


def look_up(data: dict, record: str, use: str, parameters: dict) -> list[dict]:
    """Return the one matching timeline. Anything else means NIST's data changed shape."""
    entries = next(item["status"] for item in data["records"] if item["id"] == record)
    found = [
        entry["timeline"]
        for entry in entries
        if use in entry["uses"]
        and all(
            applies(allowed, parameters[name])
            for name, allowed in entry.get("parameters", {}).items()
        )
    ]
    if len(found) != 1:
        raise ValueError(f"{len(found)} rows for {record} {use} {parameters}")
    return found[0]


def extract(data: dict) -> dict:
    return {
        "source": URL,
        "rows": {name: look_up(data, *row) for name, row in ROWS.items()},
    }


def main(check: bool, get=fetch) -> int:
    status, body = get(URL)
    if status != 200:
        print(f"could not check  {URL}  ({f'HTTP {status}' if status else body})")
        return 0 if check else 1
    current = extract(json.loads(body))
    if not check:
        EXTRACT.write_text(json.dumps(current, indent=2) + "\n", encoding="utf-8")
        return 0
    if current == json.loads(EXTRACT.read_text(encoding="utf-8")):
        print("ok               NIST's transition schedule matches the kit's extract")
        return 0
    print("NIST's transition schedule changed. Run tools/nist_schedule.py and review the result")
    return 1


if __name__ == "__main__":
    if sys.argv[1:] not in ([], ["--check"]):
        raise SystemExit(__doc__)
    sys.exit(main(check=bool(sys.argv[1:])))
