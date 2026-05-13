from __future__ import annotations


def test_stream_requires_login(client):
    rv = client.get("/stream")
    assert rv.status_code == 302


def test_stream_first_chunk_contains_sse_event(logged_in_client):
    rv = logged_in_client.get("/stream", buffered=False)
    assert rv.status_code == 200
    # Consume first yielded chunk from generator.
    first = next(rv.response)
    assert b"event:" in first or b"hello" in first
