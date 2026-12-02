"""Protected export submission and streaming 64 KiB chunked download controller."""

import base64
import binascii

from .backend import BackendError, _valid_uuid7, _valid_wire_ref

EXPORT_CHUNK_BYTES = 64 * 1024
_MAX_DOWNLOAD_BYTES = 160 * 1024 * 1024


def valid_export_id(value):
    return isinstance(value, str) and value.startswith("export-") and _valid_uuid7(value[7:])


def valid_export_file_name(value):
    if not isinstance(value, str) or len(value) < 4 or not value[:2].isascii() or not value[:2].isdecimal():
        return False
    index = int(value[:2])
    return 1 <= index <= 64 and value[2:] in ("-object.md", "-protected.bin")


def _decode_chunk(reply):
    if (
        not isinstance(reply, dict)
        or not isinstance(reply.get("data_base64"), str)
        or type(reply.get("has_more")) is not bool
    ):
        raise BackendError("invalid_read_response")
    try:
        return base64.b64decode(reply["data_base64"], validate=True), reply["has_more"]
    except (binascii.Error, ValueError) as error:
        raise BackendError("invalid_read_response") from error


async def submit_export(backend, payload):
    if set(payload) != {"selections"} or not isinstance(payload["selections"], list):
        raise BackendError("invalid_input")
    selections = payload["selections"]
    if not 1 <= len(selections) <= 64:
        raise BackendError("invalid_input")
    clean = []
    for item in selections:
        if not isinstance(item, dict) or not set(item).issubset({"object_ref", "expected_revision_ref"}):
            raise BackendError("invalid_input")
        obj_ref = item.get("object_ref")
        rev_ref = item.get("expected_revision_ref")
        if not _valid_wire_ref(obj_ref) or (rev_ref is not None and not _valid_wire_ref(rev_ref)):
            raise BackendError("invalid_input")
        clean.append({"object_ref": obj_ref, "expected_revision_ref": rev_ref})
    result = await backend.export_objects(clean)
    export_id = result.get("export_id")
    files = []
    if result.get("status") == "published" and valid_export_id(export_id):
        try:
            listing = await backend.export_download(export_id, None)
            files = listing["files"]
        except BackendError:
            files = []
    return {
        "status": result["status"],
        "export_id": export_id,
        "frontier": str(result["frontier"]),
        "object_count": result["object_count"],
        "total_bytes": result["total_bytes"],
        "reason": result.get("reason"),
        "files": files,
    }


async def open_export_download(backend, payload, *, session_active=None):
    if (
        set(payload) != {"export_id", "file_name"}
        or not valid_export_id(payload["export_id"])
        or not valid_export_file_name(payload["file_name"])
    ):
        raise BackendError("invalid_input")
    export_id, file_name = payload["export_id"], payload["file_name"]
    # Prefetch chunk 0 before HTTP 200 headers so auth/not_found/conflict errors stay clean JSON responses.
    first_reply = await backend.export_download(export_id, file_name, offset=0, length=EXPORT_CHUNK_BYTES)
    first_chunk, initial_more = _decode_chunk(first_reply)
    total_bytes = first_reply.get("total_bytes")
    if total_bytes is not None:
        if type(total_bytes) is not int or total_bytes < 0:
            raise BackendError("invalid_read_response")
        if total_bytes > _MAX_DOWNLOAD_BYTES:
            raise BackendError("resource_exhausted")
        if len(first_chunk) > total_bytes or (not initial_more and len(first_chunk) != total_bytes):
            raise BackendError("invalid_read_response")
    if len(first_chunk) > _MAX_DOWNLOAD_BYTES or (initial_more and not first_chunk):
        raise BackendError("resource_exhausted" if len(first_chunk) > _MAX_DOWNLOAD_BYTES else "invalid_read_response")

    async def chunks():
        offset = len(first_chunk)
        has_more = initial_more
        if first_chunk:
            yield first_chunk
        while has_more:
            if session_active is not None and not session_active():
                raise BackendError("session_expired")
            reply = await backend.export_download(
                export_id, file_name, offset=offset, length=EXPORT_CHUNK_BYTES
            )
            if total_bytes is not None and reply.get("total_bytes") not in (None, total_bytes):
                raise BackendError("conflict")
            chunk, has_more = _decode_chunk(reply)
            if not chunk:
                raise BackendError("invalid_read_response")
            offset += len(chunk)
            if offset > _MAX_DOWNLOAD_BYTES:
                raise BackendError("resource_exhausted")
            if total_bytes is not None and (offset > total_bytes or (not has_more and offset != total_bytes)):
                raise BackendError("invalid_read_response")
            yield chunk

    media_type = "text/markdown; charset=utf-8" if file_name.endswith(".md") else "application/octet-stream"
    return {
        "file_name": file_name,
        "media_type": media_type,
        "total_bytes": total_bytes,
        "chunks": chunks(),
    }
