"""Redacted TOML configuration inspection, non-authoritative draft precheck, and optimistic write/reload."""

import tomllib

from .backend import BackendError, _valid_uuid7


async def read_config_view(backend):
    doc = await backend.config_read()
    return {
        "source": doc["source"],
        "file_hash": doc["file_hash"],
        "active_hash": doc.get("active_hash", ""),
        "pending_hash": doc.get("pending_hash"),
        "authoritative": "native",
    }


def precheck_toml_draft(payload):
    if set(payload) != {"source"} or not isinstance(payload["source"], str):
        raise BackendError("invalid_input")
    source = payload["source"]
    if len(source.encode("utf-8")) > 128 * 1024:
        return {"valid": False, "error": "配置草稿超过 128 KiB 限制", "authoritative": False}
    try:
        parsed = tomllib.loads(source)
    except tomllib.TOMLDecodeError as error:
        return {"valid": False, "error": f"TOML 语法错误（非权威预检）: {error}", "authoritative": False}
    version = parsed.get("config_version")
    if version != 1:
        return {"valid": False, "error": "config_version 必须为 1（仍须由 Native 最终裁决）", "authoritative": False}
    return {"valid": True, "error": None, "authoritative": False}


async def submit_config_write(backend, payload):
    if set(payload) != {"request_id", "source", "expected_file_hash"}:
        raise BackendError("invalid_input")
    request_id, source, expected_hash = payload["request_id"], payload["source"], payload["expected_file_hash"]
    if (
        not _valid_uuid7(request_id)
        or not isinstance(source, str)
        or len(source.encode("utf-8")) > 128 * 1024
        or not isinstance(expected_hash, str)
        or len(expected_hash) != 64
    ):
        raise BackendError("invalid_input")
    result = await backend.config_write(request_id, source, expected_hash)
    doc = await backend.config_read()
    return {
        "request_id": request_id,
        "outcome": result["outcome"],
        "active_hash": bytes(result["active_hash"]).hex(),
        "pending_hash": bytes(result["pending_hash"]).hex() if result.get("pending_hash") else None,
        "file_hash": doc["file_hash"],
        "source": doc["source"],
    }


async def submit_config_reload(backend, payload):
    if set(payload) != {"request_id"} or not _valid_uuid7(payload["request_id"]):
        raise BackendError("invalid_input")
    result = await backend.config_reload(payload["request_id"])
    doc = await backend.config_read()
    return {
        "request_id": payload["request_id"],
        "outcome": result["outcome"],
        "active_hash": bytes(result["active_hash"]).hex(),
        "pending_hash": bytes(result["pending_hash"]).hex() if result.get("pending_hash") else None,
        "file_hash": doc["file_hash"],
        "source": doc["source"],
    }
