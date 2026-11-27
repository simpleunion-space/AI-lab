"""Check the signed-in Open WebUI session and one isolated RAG document."""
from __future__ import annotations

import json
import re
from urllib.parse import quote, urlencode
from uuid import uuid4

from playwright.sync_api import Error, expect


DEFAULT_MODEL = "local/qwen/qwen3.8-27b"
EMBEDDING_MODELS = {"local/qwen/qwen3-embedding-8b", "qwen3-embedding-8b"}
FILE_UUID = re.compile(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", re.IGNORECASE)


def json_get(context, base, path, headers):
    try:
        response = context.request.get(base + path, headers=headers, timeout=15_000, max_redirects=0)
        return response.status, response.json() if response.ok else None
    except (Error, ValueError):
        return 0, None


def clean_rag_file(context, base, headers, filename, ids):
    """Discover a lost upload receipt by the exact random filename."""
    query = urlencode({"filename": filename, "content": "false", "limit": 100})
    endpoint = base + "/api/v1/files/search?" + query

    def matching_ids():
        response = context.request.get(endpoint, headers=headers, timeout=30_000, max_redirects=0)
        if response.status == 404:
            return set()
        if not response.ok:
            raise ValueError("test file search unavailable")
        rows = response.json()
        if not isinstance(rows, list) or len(rows) >= 100:
            raise ValueError("invalid test file inventory")
        matches = {row.get("id") for row in rows if isinstance(row, dict) and row.get("filename") == filename}
        if any(not isinstance(value, str) or not FILE_UUID.fullmatch(value) for value in matches):
            raise ValueError("invalid test file ID")
        return matches

    try:
        ids.update(matching_ids())
        clean = True
        for value in sorted(ids):
            response = context.request.delete(base + "/api/v1/files/" + quote(value, safe=""),
                                              headers=headers, timeout=30_000, max_redirects=0)
            clean &= response.ok or response.status == 404
        return clean and not matching_ids()
    except (Error, ValueError, TypeError):
        return False


def exercise_rag(context, base, headers):
    nonce = uuid4().hex[:12]
    marker = "AI_STAND_RAG_" + nonce
    filename = "ai-stand-rag-check-" + nonce + ".txt"
    content = f"This ai-stand synthetic RAG test document contains a sample marker: {marker}."
    ids: set[str] = set()

    def check():
        upload = context.request.post(
            base + "/api/v1/files/?process=false&process_in_background=false",
            multipart={"file": {"name": filename, "mimeType": "text/plain", "buffer": content.encode()}},
            headers=headers, timeout=180_000, max_redirects=0,
        )
        if not upload.ok:
            return False, f"rag_upload_http_{upload.status}"
        file = upload.json()
        file_id = file.get("id") if isinstance(file, dict) else None
        if not isinstance(file_id, str) or not FILE_UUID.fullmatch(file_id):
            return False, "rag_file_id_missing"
        ids.add(file_id)
        processed = context.request.post(
            base + "/api/v1/retrieval/process/file", data={"file_id": file_id, "content": content},
            headers=headers, timeout=180_000, max_redirects=0,
        )
        if not processed.ok:
            return False, f"rag_processing_http_{processed.status}"
        process_result = processed.json()
        if not isinstance(process_result, dict) or process_result.get("status") is not True:
            return False, "rag_processing_failed"
        query = context.request.post(
            base + "/api/v1/retrieval/query/doc",
            data={"collection_name": "file-" + file_id, "query": "What is the sample marker?",
                  "k": 1, "r": 0.000001},
            headers=headers, timeout=180_000, max_redirects=0,
        )
        if not query.ok:
            return False, f"rag_query_http_{query.status}"
        if marker not in json.dumps(query.json()):
            return False, "rag_retrieval_miss"
        return True, "authenticated_role_catalog_default_and_rag"

    try:
        passed, reason = check()
    except (Error, ValueError, TypeError):
        passed, reason = False, "rag_request_failed"
    if not clean_rag_file(context, base, headers, filename, ids):
        passed, reason = False, "rag_test_cleanup_failed"
    return {"status": "PASS" if passed else "FAIL", "reason": reason,
            "cleanupCollections": sorted("file-" + value for value in ids)}


def verify_session(page, context, base, account, principal):
    token = page.evaluate("() => localStorage.getItem('token')")
    headers = {"Authorization": "Bearer " + token} if isinstance(token, str) and token else {}
    _, identity = json_get(context, base, "/api/v1/auths/", headers)
    expected_email = principal.get("email")
    if (not isinstance(identity, dict) or not isinstance(identity.get("email"), str)
            or not isinstance(expected_email, str) or not expected_email
            or identity["email"].casefold() != expected_email.casefold()):
        return {"status": "FAIL", "reason": "target_identity_mismatch"}
    if identity.get("role") != ("user" if account == "test-user" else "admin"):
        return {"status": "FAIL", "reason": "target_role_mismatch"}
    status, catalog = json_get(context, base, "/api/models", headers)
    rows = catalog.get("data") if isinstance(catalog, dict) else catalog
    if not isinstance(rows, list) or not rows or status != 200:
        return {"status": "FAIL", "reason": "model_catalog_empty" if status == 200 else "model_catalog_unavailable"}
    models = [{row[field] for field in ("id", "name") if isinstance(row.get(field), str)}
              for row in rows if isinstance(row, dict)]
    if not any(ids & {DEFAULT_MODEL, DEFAULT_MODEL.removeprefix("local/")} for ids in models):
        return {"status": "FAIL", "reason": "default_chat_model_unavailable"}
    if any(ids & EMBEDDING_MODELS for ids in models):
        return {"status": "FAIL", "reason": "embedding_model_exposed_as_chat"}
    status, config = json_get(context, base, "/api/config", headers)
    defaults = config.get("default_models") if isinstance(config, dict) else None
    effective = {model.strip() for model in defaults.split(",")} if isinstance(defaults, str) else set()
    chosen = [ids for ids in models if effective & ids]
    if status != 200 or not chosen:
        return {"status": "FAIL", "reason": "effective_default_model_unavailable"}
    if not any(DEFAULT_MODEL in ids for ids in chosen):
        return {"status": "FAIL", "reason": "default_chat_display_name_mismatch"}
    try:
        home = page.goto(base + "/", wait_until="domcontentloaded", timeout=30_000)
        if home is None or home.status != 200 or page.url != base + "/":
            return {"status": "FAIL", "reason": "new_chat_page_unavailable"}
        selected = page.locator("#model-selector-model-button").get_by_text(DEFAULT_MODEL, exact=True)
        expect(selected).to_be_visible(timeout=30_000)
    except (Error, AssertionError):
        return {"status": "FAIL", "reason": "new_chat_default_selection_unverified"}
    return exercise_rag(context, base, headers)
