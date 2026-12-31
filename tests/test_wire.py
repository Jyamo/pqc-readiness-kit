"""The recording parser, on hand-made bytes. No OpenSSL is needed."""

import pytest
import wire


def number(value: int, size: int) -> bytes:
    return value.to_bytes(size)


def block(data: bytes, size: int) -> bytes:
    return number(len(data), size) + data


def record(kind: int, body: bytes) -> bytes:
    return number(kind, 1) + b"\x03\x03" + block(body, 2)


def message(kind: int, body: bytes) -> bytes:
    return number(kind, 1) + block(body, 3)


def server_hello(group: int | None, share: bytes | None = b"") -> bytes:
    extensions = b""
    if group is not None:
        value = number(group, 2) + (b"" if share is None else block(share, 2))
        extensions = number(43, 2) + block(b"\x03\x04", 2) + number(51, 2) + block(value, 2)
    body = b"\x03\x03" + bytes(32) + block(b"", 1) + b"\x13\x02" + b"\0"
    return message(2, body + (block(extensions, 2) if extensions else b""))


def test_group_and_share_size_are_read():
    seen = wire.answer(record(22, server_hello(0x11EC, bytes(1120))))
    assert (seen.version, seen.group, seen.share_size) == (0x0304, 0x11EC, 1120)
    assert not seen.retried


def test_retry_is_not_mistaken_for_the_final_answer():
    retry = record(22, server_hello(0x11EC, None))
    final = record(22, server_hello(0x001D, bytes(32)))
    seen = wire.answer(retry + record(20, b"\x01") + final)
    assert (seen.group, seen.share_size, seen.retried) == (0x001D, 32, True)


def test_alert_is_read_even_after_a_retry():
    assert wire.answer(record(21, b"\x02\x28")).alert == 40
    assert wire.answer(record(22, server_hello(0x11EC, None)) + record(21, b"\x02\x28")).alert == 40


def test_message_split_over_two_records():
    hello = server_hello(0x11EC, bytes(1120))
    assert wire.answer(record(22, hello[:50]) + record(22, hello[50:])).group == 0x11EC


@pytest.mark.parametrize(
    ("key_exchange", "ephemeral", "group"),
    [
        (b"", False, None),
        (message(12, b"\x03\x00\x1d" + bytes(40)), True, 0x001D),
        (message(12, b"\x01\x80" + bytes(400)), True, None),
    ],
)
def test_tls12_key_exchange(key_exchange, ephemeral, group):
    body = server_hello(None) + message(11, bytes(10)) + key_exchange + message(14, b"")
    encrypted = record(20, b"\x01") + record(22, b"\x99" * 40)
    seen = wire.answer(record(22, body) + encrypted)
    assert (seen.version, seen.ephemeral, seen.group) == (0x0303, ephemeral, group)


def test_cut_off_recording_is_an_error():
    data = record(22, server_hello(0x11EC, bytes(1120)))
    with pytest.raises(ValueError, match="too early"):
        wire.answer(data[:-1])


def test_application_data_is_noticed():
    assert wire.application_data(record(22, b"\0") + record(23, b"\0"))
    assert not wire.application_data(record(22, b"\0"))
