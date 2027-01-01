"""Read the unencrypted start of a recorded TLS connection.

This is what someone recording the traffic sees. It is a second opinion on what
OpenSSL reports about itself. Nothing is decrypted, and only the fields the demo
needs are read. Input must come from the demo's own recordings.
"""

from dataclasses import dataclass, field

HANDSHAKE, ALERT, APPLICATION_DATA = 22, 21, 23
CLIENT_HELLO, SERVER_HELLO, SERVER_KEY_EXCHANGE, SERVER_HELLO_DONE = 1, 2, 12, 14
SUPPORTED_GROUPS, SUPPORTED_VERSIONS, KEY_SHARE = 10, 43, 51
X25519MLKEM768 = 0x11EC  # RFC 10024, section 7.1


@dataclass
class Offer:
    """What a ClientHello offers."""

    size: int  # of the whole message, in bytes
    groups: list[int] = field(default_factory=list)
    shares: dict[int, int] = field(default_factory=dict)  # group: size in bytes


@dataclass
class Answer:
    """What the server chose, or the alert it sent instead."""

    version: int | None = None
    cipher_suite: int | None = None
    group: int | None = None
    share_size: int | None = None
    retried: bool = False  # the server asked for a different key share
    ephemeral: bool = False  # the server sent a key made for this connection
    alert: int | None = None


class Reader:
    def __init__(self, data: bytes):
        self.data, self.position = data, 0

    def take(self, size: int) -> bytes:
        part = self.data[self.position : self.position + size]
        if len(part) != size:
            raise ValueError("recording ends too early")
        self.position += size
        return part

    def number(self, size: int) -> int:
        return int.from_bytes(self.take(size))

    def block(self, length_size: int) -> bytes:
        return self.take(self.number(length_size))

    def __bool__(self) -> bool:
        return self.position < len(self.data)


def records(data: bytes) -> list[tuple[int, bytes]]:
    reader, found = Reader(data), []
    while reader:
        kind = reader.number(1)
        reader.take(2)  # legacy version
        found.append((kind, reader.block(2)))
    return found


def handshake(data: bytes) -> list[tuple[int, bytes]]:
    """Unencrypted handshake messages, up to the point where encryption starts."""
    reader = Reader(b"".join(body for kind, body in records(data) if kind == HANDSHAKE))
    found = []
    while reader:
        kind = reader.number(1)
        found.append((kind, reader.block(3)))
        if kind == SERVER_HELLO_DONE:
            break
    return found


def _extensions(reader: Reader) -> dict[int, bytes]:
    if not reader:
        return {}
    inner, found = Reader(reader.block(2)), {}
    while inner:
        kind = inner.number(2)
        found[kind] = inner.block(2)
    return found


def offers(client_data: bytes) -> list[Offer]:
    """One entry per ClientHello. A second one follows a retry request."""
    return [
        _offer(body)
        for kind, body in records(client_data)
        if kind == HANDSHAKE
        and body[0] == CLIENT_HELLO
        and len(body) == 4 + int.from_bytes(body[1:4])
    ]


def _offer(message: bytes) -> Offer:
    reader = Reader(message[4:])
    reader.take(34)  # version and random
    reader.block(1)  # session
    reader.block(2)  # cipher suites
    reader.block(1)  # compression
    extensions, offer = _extensions(reader), Offer(len(message))
    if SUPPORTED_GROUPS in extensions:
        groups = Reader(Reader(extensions[SUPPORTED_GROUPS]).block(2))
        while groups:
            offer.groups.append(groups.number(2))
    if KEY_SHARE in extensions:
        shares = Reader(Reader(extensions[KEY_SHARE]).block(2))
        while shares:
            group = shares.number(2)
            offer.shares[group] = len(shares.block(2))
    return offer


def answer(server_data: bytes) -> Answer:
    result = Answer()
    for kind, body in records(server_data):
        if kind == ALERT and len(body) == 2:
            result.alert = body[1]
    for kind, body in handshake(server_data) if result.alert is None else []:
        reader = Reader(body)
        if kind == SERVER_HELLO:
            result.version = reader.number(2)
            reader.take(32)  # random
            reader.block(1)  # session
            result.cipher_suite = reader.number(2)
            reader.take(1)  # compression
            extensions = _extensions(reader)
            if SUPPORTED_VERSIONS in extensions:
                result.version = int.from_bytes(extensions[SUPPORTED_VERSIONS])
            if KEY_SHARE in extensions:
                share = Reader(extensions[KEY_SHARE])
                result.group, result.ephemeral = share.number(2), True
                if share:
                    result.share_size = len(share.block(2))
                else:  # a retry request names a group but carries no share
                    result.retried = True
        elif kind == SERVER_KEY_EXCHANGE:  # TLS 1.2 only
            result.ephemeral = True
            if reader.number(1) == 3:  # a named curve. Otherwise finite-field DH
                result.group = reader.number(2)
    return result


def application_data(data: bytes) -> bool:
    return any(kind == APPLICATION_DATA for kind, _ in records(data))
