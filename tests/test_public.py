"""Public contract tests for the OPC UA style session layer."""

from __future__ import annotations

from opcuasession import (
    BAD_SEQUENCE,
    BAD_STATE,
    GOOD,
    format_response,
    handle_message,
    new_server,
    parse_message,
    sign,
)

SECRET = b"guard-secret"


def build_raw(payload, seq=0, chunk="F", channel=0, request=100, key=None, mtype="MSG"):
    secured = key is not None
    flags = 0x01 if secured else 0x00
    total = 21 + len(payload) + (16 if secured else 0)
    header = (
        mtype.encode()
        + chunk.encode()
        + total.to_bytes(4, "little")
        + channel.to_bytes(4, "little")
        + seq.to_bytes(4, "little")
        + request.to_bytes(4, "little")
        + bytes([flags])
    )
    body = header + payload
    return body + (sign(key, body) if secured else b"")


def build(service, fields=b"", **kwargs):
    return build_raw(bytes([service]) + fields, **kwargs)


def open_channel(server, seq=1, request=100):
    response = handle_message(build(0x01, b"a" * 32, seq=seq, request=request), server)
    return int.from_bytes(response.payload, "little")


def create_session(server, cid, seq, request):
    nonce = b"b" * 32
    response = handle_message(
        build(0x02, nonce, seq=seq, request=request, channel=cid), server
    )
    server_nonce = response.payload[4:20]
    token = response.payload[20:36]
    return sign(SECRET, nonce + server_nonce), token, server_nonce


def test_chunk_header_and_payload_are_decoded() -> None:
    message = parse_message(build(0x04, b"\x01\x00\x02\x00", seq=4, channel=7, request=105))
    assert (message.mtype, message.chunk) == ("MSG", "F")
    assert (message.channel_id, message.sequence, message.request_id) == (7, 4, 105)
    assert message.payload == b"\x04\x01\x00\x02\x00"


def test_chunk_sequences_must_advance_by_one() -> None:
    server = new_server(SECRET)
    first = handle_message(build_raw(b"\x04\x01", seq=1, chunk="C", request=7), server)
    assert first.pending is True
    second = handle_message(build_raw(b"\x00", seq=3, chunk="F", request=7), server)
    assert second.status == BAD_SEQUENCE


def test_activation_succeeds_with_a_valid_signature() -> None:
    server = new_server(SECRET)
    cid = open_channel(server)
    key, token, nonce = create_session(server, cid, seq=2, request=101)
    response = handle_message(
        build(0x03, token + sign(key, nonce), seq=3, request=102, channel=cid, key=key),
        server,
    )
    assert response.status == GOOD
    assert format_response(response).startswith("status=0x00 service=0x03 request=102")


def test_session_creation_needs_an_open_channel() -> None:
    server = new_server(SECRET)
    response = handle_message(build(0x02, b"b" * 32, seq=1, request=100), server)
    assert response.status == BAD_STATE


def test_read_needs_an_activated_session() -> None:
    server = new_server(SECRET)
    cid = open_channel(server)
    key, token, nonce = create_session(server, cid, seq=2, request=101)
    response = handle_message(
        build(0x04, b"\x01\x00", seq=3, request=102, channel=cid, key=key), server
    )
    assert response.status == BAD_STATE