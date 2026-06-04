import pytest
from fastapi import HTTPException
from unittest.mock import MagicMock
from types import SimpleNamespace

from src.auth_helpers import _auth_disabled
import routes.session_routes as SR
import routes.document_helpers as DH
import routes.document_routes as DR
from src.tool_implementations import _owned_document_query


def _req(**state):
    return SimpleNamespace(state=SimpleNamespace(**state))


def _route(router, path, method="GET"):
    for r in router.routes:
        # Check either matching path exactly or with route parameters like {session_id}
        if (r.path == path or r.path.rstrip("/") == path.rstrip("/")) and method in getattr(r, "methods", set()):
            return r.endpoint
    raise AssertionError(f"route not found: {path} among {[rt.path for rt in router.routes]}")


def test_session_owner_bypass_when_auth_disabled(monkeypatch):
    monkeypatch.setattr(SR, "_auth_disabled", lambda: True)

    # _verify_session_owner should return early (none exception) even if request has current_user = None
    req = _req(current_user=None)
    SR._verify_session_owner(req, "any-session")


def test_session_owner_checks_when_auth_enabled(monkeypatch):
    monkeypatch.setattr(SR, "_auth_disabled", lambda: False)
    db_mock = MagicMock()
    row_mock = SimpleNamespace(owner="bob")
    db_mock.query.return_value.filter.return_value.first.return_value = row_mock
    monkeypatch.setattr(SR, "SessionLocal", lambda: db_mock)

    # Should raise 403 when user is None
    req = _req(current_user=None)
    with pytest.raises(HTTPException) as exc:
        SR._verify_session_owner(req, "any-session")
    assert exc.value.status_code == 403

    # Should raise 404 when there is a mismatch
    req_alice = _req(current_user="alice")
    with pytest.raises(HTTPException) as exc:
        SR._verify_session_owner(req_alice, "any-session")
    assert exc.value.status_code == 404


def test_list_archived_sessions_bypass_when_auth_disabled(monkeypatch):
    monkeypatch.setattr(SR, "_auth_disabled", lambda: True)
    db_mock = MagicMock()
    q_mock = MagicMock()
    db_mock.query.return_value.filter.return_value = q_mock
    monkeypatch.setattr(SR, "SessionLocal", lambda: db_mock)

    req = _req(current_user=None)
    # Set up session routes to register routes on SR.router
    SR.setup_session_routes(MagicMock(), {})
    list_archived_sessions = _route(SR.router, "/api/sessions/archived")

    # Call the endpoint; it should not raise 403 and should not filter by owner
    list_archived_sessions(req)
    db_mock.query.assert_called_once()


def test_verify_doc_owner_bypass_when_auth_disabled(monkeypatch):
    monkeypatch.setattr(DH, "_auth_disabled", lambda: True)

    db_mock = MagicMock()
    doc_mock = SimpleNamespace(id="doc1", owner="bob")
    # Should not raise exception even with mismatched user/None user when auth is disabled
    DH._verify_doc_owner(db_mock, doc_mock, None)
    DH._verify_doc_owner(db_mock, doc_mock, "alice")


def test_verify_doc_owner_checks_when_auth_enabled(monkeypatch):
    monkeypatch.setattr(DH, "_auth_disabled", lambda: False)

    db_mock = MagicMock()
    doc_mock = SimpleNamespace(id="doc1", owner="bob")

    # None user raises 403
    with pytest.raises(HTTPException) as exc:
        DH._verify_doc_owner(db_mock, doc_mock, None)
    assert exc.value.status_code == 403

    # Mismatched user raises 404
    with pytest.raises(HTTPException) as exc:
        DH._verify_doc_owner(db_mock, doc_mock, "alice")
    assert exc.value.status_code == 404


def test_document_owner_filter_bypass_when_auth_disabled(monkeypatch):
    monkeypatch.setattr(DH, "_auth_disabled", lambda: True)
    q_mock = MagicMock()
    # Should return query unmodified when auth is disabled
    res = DH._owner_session_filter(q_mock, None)
    assert res is q_mock
    q_mock.filter.assert_not_called()


def test_owned_document_query_bypass_when_auth_disabled(monkeypatch):
    # In src/tool_implementations.py
    monkeypatch.setattr("src.auth_helpers._auth_disabled", lambda: True)
    q_mock = MagicMock()
    res = _owned_document_query(q_mock, None, None)
    assert res is q_mock
    q_mock.filter.assert_not_called()


def test_list_documents_bypass_when_auth_disabled(monkeypatch):
    monkeypatch.setattr(DR, "_auth_disabled", lambda: True)
    db_mock = MagicMock()
    session_mock = SimpleNamespace(id="sess1", owner="bob")
    db_mock.query.return_value.filter.return_value.first.return_value = session_mock
    monkeypatch.setattr(DR, "SessionLocal", lambda: db_mock)

    req = _req(current_user=None)
    router = DR.setup_document_routes(MagicMock())
    list_documents = _route(router, "/api/documents/{session_id}")

    # Calling list_documents should not raise 403 or 404 when auth is disabled
    import asyncio
    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(list_documents(req, "sess1"))
    finally:
        loop.close()
