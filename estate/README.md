# Sample estate

A small, fictional organisation with cryptography planted in it. The scanner is
tested against these files, and [ranked](../docs/example-priorities.md) as an example. Nothing here
belongs to a real organisation, and nothing here is safe to copy.

| Folder | What it stands for |
|---|---|
| `web/` | Public shop |
| `orders/` | Order service |
| `archive/` | Customer records kept for decades, and an old portal to read them |
| `admin/` | Administration host |
| `partner/` | Partner gateway, already moved to hybrid key exchange |
| `legacy/` | Old intranet that relies on defaults |
| `build/`, `release/` | Software build and signing |
| `batch/` | Keys for overnight jobs. Generated, not committed |
| `docs/` | Notes that mention cryptography but contain none |

## Ground truth

[ground-truth.yaml](ground-truth.yaml) lists every planted item, what it really
is, and whether the scanner is expected to find it, find only part of it, or miss
it. It was written before the scanner, so the scanner is held to it and not the
other way round. Decoys look like cryptography and must not be reported.

The file also lists known gaps that this estate does not plant.

### Changes made after the scanner

Changing the pass mark to suit the scanner would defeat its purpose, so every
such change is listed here.

- **P19 and P20:** `reported_use: unknown` was added. A pattern can see that Java
  or JavaScript code creates an RSA key, but not what the key is for. The real
  use is still recorded.
- **Endpoints E01 to E03** were added with the TLS probe.

## How the ground truth is checked

[tests/test_estate.py](../tests/test_estate.py) checks it without the scanner:

- OpenSSL reads each certificate, request and key.
- Each planted program is run, and OpenSSL reads the key it creates.
- OpenSSL confirms that the archive portal's cipher uses static RSA key exchange.
- Each listed line must hold the listed text.
- Every file must be listed, and a file may not mention an algorithm family that
  its entry leaves out.

**Not tested:** the nginx, sshd and OpenSSL configuration files are not loaded
into those programs. Only their text is checked.

## Keys

No private key is committed. The keys behind the committed certificates and
public keys were discarded when the files were made. To make a full copy with
fresh sample keys, using the tools from the main [README](../README.md):

```bash
python tools/prepare_estate.py /tmp/estate
```
