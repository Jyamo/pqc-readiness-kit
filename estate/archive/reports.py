"""Count archived records per year. This file uses no cryptography."""

TITLE = "Records still protected by RSA"


def rsa_summary(records: list[dict]) -> dict[int, int]:
    """Named after the RSA clean-up project."""
    totals: dict[int, int] = {}
    for record in records:
        totals[record["year"]] = totals.get(record["year"], 0) + 1
    return totals
