"""OPC UA style secure channel and session handling with HMAC-SHA256.

Chunked messages carry a channel id, a sequence number and a request id.
The server walks through closed -> channel -> created -> activated, checks
every secured chunk against the session key, reassembles fragments and only
then dispatches the service request.

Wire layout of the fixed 21-byte chunk header::

    type(3) chunk(1) length(4 LE) channel(4 LE)
    sequence(4 LE) request(4 LE) flags(1)

``length`` is the total number of bytes of the whole message, including the
header, the payload and the optional 16-byte authenticator trailer.  When
the flags byte has bit 0 set the message ends with a 16-byte
HMAC-SHA256 truncation (the *first* 16 digest bytes) covering every byte
from the type field through the last payload byte.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field, replace

HEADER = 21
MAC_LEN = 16
AUTH_FLAG = 0x01
TYPES = (b"MSG", b"OPN", b"CLO")
CHUNKS = (b"C", b"F")

GOOD = 0x00
BAD_SEQUENCE = 0x01
BAD_SIGNATURE = 0x02
BAD_STATE = 0x03
BAD_TOKEN = 0x04
BAD_REQUEST = 0x05

PHASE_CLOSED = "closed"
PHASE_CHANNEL = "channel"
PHASE_CREATED = "created"
PHASE_ACTIVATED = "activated"


class MessageError(ValueError):
    """Raised when a message cannot be decoded."""


@dataclass(frozen=True)
class Message:
    mtype: str
    chunk: str
    size: int
    channel_id: int
    sequence: int
    request_id: int
    flags: int
    payload: bytes
    mac: bytes
    signed: bytes


@dataclass(frozen=True)
class Response:
    status: int
    service: int = 0
    request_id: int = 0
    channel_id: int = 0
    payload: bytes = b""
    error: str = ""
    pending: bool = False


@dataclass
class Server:
    secret: bytes
    phase: str = PHASE_CLOSED
    channel_id: int = 0
    sequence: int = -1
    session_id: int = 0
    token: bytes = b""
    server_nonce: bytes = b""
    client_nonce: bytes = b""
    key: bytes = b""
    requests: int = 0
    pending: list = field(default_factory=list)


def sign(key, data):
    """Return the first ``MAC_LEN`` bytes of HMAC-SHA256 over ``data``."""
    if not isinstance(key, (bytes, bytearray)) or not isinstance(data, (bytes, bytearray)):
        raise MessageError("sign needs bytes")
    return hmac.new(bytes(key), bytes(data), hashlib.sha256).digest()[:MAC_LEN]


def parse_message(data):
    """Decode the fixed 21-byte chunk header and split payload / authenticator."""
    if not isinstance(data, (bytes, bytearray)):
        raise MessageError("message must be bytes")
    raw = bytes(data)
    if len(raw) < HEADER:
        raise MessageError("message shorter than the chunk header")
    mtype = raw[0:3]
    if mtype not in TYPES:
        raise MessageError("unsupported message type")
    chunk = raw[3:4]
    if chunk not in CHUNKS:
        raise MessageError("unsupported chunk flag")
    size = int.from_bytes(raw[4:8], "little")
    if size != len(raw):
        raise MessageError("size field does not match the message")
    channel_id = int.from_bytes(raw[8:12], "little")
    sequence = int.from_bytes(raw[12:16], "little")
    request_id = int.from_bytes(raw[16:20], "little")
    flags = raw[20]
    secured = bool(flags & AUTH_FLAG)
    # The authenticator is the fixed trailer; everything before it is signed.
    end = len(raw) - MAC_LEN if secured else len(raw)
    if end < HEADER:
        raise MessageError("message too short for its authenticator")
    payload = raw[HEADER:end]
    mac = raw[end:] if secured else b""
    return Message(
        mtype=mtype.decode("ascii"),
        chunk=chunk.decode("ascii"),
        size=size,
        channel_id=channel_id,
        sequence=sequence,
        request_id=request_id,
        flags=flags,
        payload=payload,
        mac=mac,
        signed=raw[:end],
    )


def verify_signature(message, key):
    """Check the truncated HMAC authenticator of a parsed message."""
    if not isinstance(message, Message):
        raise MessageError("verify_signature needs a message")
    if not message.mac or len(message.mac) != MAC_LEN:
        return False
    expected = sign(key, message.signed)
    return hmac.compare_digest(expected, message.mac)


def parse_service(payload):
    """Split a service payload into its identifier and its fields."""
    if not isinstance(payload, (bytes, bytearray)):
        raise MessageError("service payload must be bytes")
    raw = bytes(payload)
    if not raw:
        raise MessageError("empty service payload")
    return raw[0], raw[1:]


def new_server(secret):
    """Create a server that owns ``secret``."""
    if not isinstance(secret, (bytes, bytearray)) or not secret:
        raise MessageError("secret must be non empty bytes")
    return Server(secret=bytes(secret))


def _response(server, message, status, payload=b"", error="", pending=False):
    """Build a response echoing the request's request id and channel id."""
    service = message.payload[0] if message.payload else 0
    return Response(
        status=status,
        service=service,
        request_id=message.request_id,
        channel_id=message.channel_id,
        payload=payload,
        error=error,
        pending=pending,
    )


def _reject_chunk_queue(server):
    """Drop every unfinished fragment after a chunk-level rejection."""
    server.pending = []


def _check_chunk(server, message):
    """Reassemble one chunk.

    Returns the assembled service payload for a complete request, or a
    ``Response`` when the chunk is only a pending intermediate fragment or
    when a chunk-level rule is violated.  Any rejection clears the
    unfinished reassembly queue.
    """
    if message.chunk == "C":
        if server.pending:
            head = server.pending[0]
            if message.request_id != head.request_id:
                _reject_chunk_queue(server)
                return _response(server, message, BAD_SEQUENCE, error="interleaved request")
            if message.sequence != server.pending[-1].sequence + 1:
                _reject_chunk_queue(server)
                return _response(server, message, BAD_SEQUENCE, error="chunk sequence gap")
        server.pending.append(message)
        return _response(server, message, GOOD, pending=True)

    # Final chunk ("F").  With no open reassembly it is a standalone message.
    if not server.pending:
        return message.payload

    head = server.pending[0]
    if message.request_id != head.request_id:
        _reject_chunk_queue(server)
        return _response(server, message, BAD_SEQUENCE, error="interleaved request")
    if message.sequence != server.pending[-1].sequence + 1:
        _reject_chunk_queue(server)
        return _response(server, message, BAD_SEQUENCE, error="chunk sequence gap")
    payload = b"".join(item.payload for item in server.pending) + message.payload
    _reject_chunk_queue(server)
    return payload


def _open_channel(server, message, fields):
    if server.phase != PHASE_CLOSED:
        return _response(server, message, BAD_STATE, error="channel already open")
    if len(fields) != 32:
        return _response(
            server, message, BAD_REQUEST, error="client nonce must be 32 bytes"
        )
    server.client_nonce = fields
    identifier = int.from_bytes(sign(server.secret, b"channel" + fields)[:4], "little")
    server.channel_id = identifier | 1
    server.phase = PHASE_CHANNEL
    return _response(
        server, message, GOOD, payload=server.channel_id.to_bytes(4, "little")
    )


def _create_session(server, message, fields):
    if server.phase != PHASE_CHANNEL:
        return _response(server, message, BAD_STATE, error="channel is not open")
    if len(fields) != 32:
        return _response(
            server, message, BAD_REQUEST, error="client nonce must be 32 bytes"
        )
    # All session material is derived and published in one step so a failed
    # validation above leaves no half-created session behind.
    server.session_id = (
        int.from_bytes(sign(server.secret, b"session" + fields)[:4], "little") | 1
    )
    server.token = sign(server.secret, b"token" + fields)
    server.server_nonce = sign(server.secret, b"nonce" + fields)
    server.key = sign(server.secret, fields + server.server_nonce)
    server.phase = PHASE_CREATED
    return _response(
        server,
        message,
        GOOD,
        payload=(
            server.session_id.to_bytes(4, "little")
            + server.server_nonce
            + server.token
        ),
    )


def _activate_session(server, message, fields):
    if server.phase != PHASE_CREATED:
        return _response(server, message, BAD_STATE, error="session is not created")
    if len(fields) != 32:
        return _response(server, message, BAD_REQUEST, error="token and signature required")
    token = fields[:16]
    signature = fields[16:]
    # Both the bearer token and the keyed signature over the server nonce
    # must verify.  Only after both succeed does the state advance; any
    # failure leaves the created session untouched and retryable.
    if not hmac.compare_digest(token, server.token):
        return _response(server, message, BAD_TOKEN, error="bad session token")
    expected_signature = sign(server.key, server.server_nonce)
    if len(signature) != MAC_LEN or not hmac.compare_digest(
        expected_signature, signature
    ):
        return _response(server, message, BAD_SIGNATURE, error="bad activation signature")
    server.phase = PHASE_ACTIVATED
    return _response(server, message, GOOD)


def _read(server, message, fields):
    if server.phase != PHASE_ACTIVATED:
        return _response(
            server, message, BAD_STATE, error="session is not activated"
        )
    if len(fields) % 2:
        return _response(
            server, message, BAD_REQUEST, error="node ids are two bytes each"
        )
    values = bytes(
        (int.from_bytes(fields[index:index + 2], "little") % 7) + 1
        for index in range(0, len(fields), 2)
    )
    return _response(server, message, GOOD, payload=values)


def _close_session(server, message, fields):
    if server.phase not in (PHASE_CREATED, PHASE_ACTIVATED):
        return _response(server, message, BAD_STATE, error="no session to close")
    # Tear the session down completely and return the channel to the
    # established state.  The old token, nonce and key can never be reused.
    server.phase = PHASE_CHANNEL
    server.session_id = 0
    server.token = b""
    server.server_nonce = b""
    server.key = b""
    return _response(server, message, GOOD)


def handle_message(data, server):
    """Process one message: decode, authenticate, order-check, reassemble, dispatch."""
    if not isinstance(server, Server):
        raise MessageError("handle_message needs a server")
    message = parse_message(data)
    server.requests += 1

    # Once a session key exists every frame must carry a valid authenticator.
    if server.key:
        if not message.flags & AUTH_FLAG:
            _reject_chunk_queue(server)
            return _response(server, message, BAD_SIGNATURE, error="message is not signed")
        if not verify_signature(message, server.key):
            _reject_chunk_queue(server)
            return _response(server, message, BAD_SIGNATURE, error="bad signature")

    # Strictly increasing sequence numbers; anything at or below the high
    # water mark is a replay.  This runs before chunk reassembly so a replay
    # can never feed a fragment into the reassembly queue.
    if message.sequence <= server.sequence:
        _reject_chunk_queue(server)
        return _response(server, message, BAD_SEQUENCE, error="sequence replay")
    server.sequence = message.sequence

    payload = _check_chunk(server, message)
    if isinstance(payload, Response):
        return payload

    service, fields = parse_service(payload)
    # Report against the reassembled service, not the last fragment's byte.
    message = replace(message, payload=payload)

    if service == 0x01:
        return _open_channel(server, message, fields)
    if service == 0x02:
        return _create_session(server, message, fields)
    if service == 0x03:
        return _activate_session(server, message, fields)
    if service == 0x04:
        return _read(server, message, fields)
    if service == 0x05:
        return _close_session(server, message, fields)
    return _response(server, message, BAD_REQUEST, error="unsupported service")


def format_response(response):
    """Render a response as one stable line with the echoed identifiers."""
    if not isinstance(response, Response):
        raise MessageError("format_response needs a response")
    return "status=0x%02x service=0x%02x request=%d channel=%d%s" % (
        response.status,
        response.service,
        response.request_id,
        response.channel_id,
        "" if not response.error else " error=" + response.error,
    )
