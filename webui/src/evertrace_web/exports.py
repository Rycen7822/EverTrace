"""Protected export submission and bounded live-permission-rechecked download controller."""

import base64

from .backend import BackendError, _valid_uuid7, _valid_wire_ref

_MAX_DOWNLOAD_BYTES = 160 * 1024 * 1024


def valid_export_id(value):
    return isinstance(value, str) and value.startswith("export-") and _valid_uuid7(value[7:])


def valid_export_file_name(value):
    if not isinstance(value, str) or len(value) < 4 or not value[:2].isascii() or not value[:2].isdecimal():
        return False
    index = int(value[:2])
    return 1 <= index <= 64 and value[2:] in ("-object.md", "-protected.bin")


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


async def read_export_files(backend, payload):
    if set(payload) != {"kind", "export_id"} or not valid_export_id(payload["export_id"]):
        raise BackendError("invalid_input")
    reply = await backend.export_download(payload["export_id"], None)
    return {"export_id": reply["export_id"], "files": reply["files"]}


async def download_export_file(backend, payload):
    if (
        set(payload) != {"export_id", "file_name"}
        or not valid_export_id(payload["export_id"])
        or not valid_export_file_name(payload["file_name"])
    ):
        raise BackendError("invalid_input")
    export_id, file_name = payload["export_id"], payload["file_name"]
    offset = 0
    chunks = []
    total_read = 0
    while True:
        reply = await backend.export_download(export_id, file_name, offset=offset, length=131_072)
        chunk = base64.b64decode(reply["data_base64"], validate=True)
        total_read += len(chunk)
        if total_read > _MAX_DOWNLOAD_BYTES:
            raise BackendError("resource_exhausted")
        chunks.append(chunk)
        offset += len(chunk)
        if not reply["has_more"] or not chunk:
            break
    media_type = "text/markdown; charset=utf-8" if file_name.endswith(".md") else "application/octet-stream"
    return {
        "file_name": file_name,
        "media_type": media_type,
        "content": b"".join(chunks),
    }
