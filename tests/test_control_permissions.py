"""访问授权变化、任务队列和 HTTP 错误必须保持一致。"""

from datetime import timedelta

import pytest
from control_fixtures import IDENTITY
from control_fixtures import db as db
from fastapi import HTTPException, Response
from http_fixtures import browser as browser
from link42_api import models, schemas
from link42_api.api_errors import LOOKING_GLASS_API_PREFIX, LookingGlassApiError
from link42_api.http_security import THIRD_PARTY_BODY_LIMIT
from link42_api.looking_glass_permissions import LOOKING_GLASS_BIRD_ROUTE_SCOPE, LOOKING_GLASS_NODE_READ_SCOPE
from link42_api.routes import agent, integrations, looking_glass
from link42_common.time import utc_now
from pydantic import ValidationError
from sqlalchemy import func, select


def issue_key(db):
    data = schemas.IntegrationApiTokenCreate(name="audit", scopes=[LOOKING_GLASS_BIRD_ROUTE_SCOPE])
    result = integrations.create_looking_glass_token(data, db)
    return db.get(models.IntegrationApiKey, result.id)


@pytest.fixture
def key(db):
    db.get(models.Node, 1).agent_capabilities = ["looking_glass.ping"]
    db.commit()
    return issue_key(db)


def submit(db, key):
    payload = schemas.LookingGlassPingRequest(target="192.0.2.3")
    result = looking_glass.submit_looking_glass_ping("node_1", payload, Response(), key, db)
    return db.scalar(select(models.LookingGlassQuery).where(models.LookingGlassQuery.public_id == result.query_id))


def poll(db):
    return [task.id for task in agent.agent_poll(schemas.AgentPollRequest(**IDENTITY), db).tasks]


@pytest.mark.parametrize("action", ["disable", "remove_scope", "expire", "revoke", "rotate", "delete"])
@pytest.mark.parametrize("running", [True, False])
def test_withdrawal_only_cancels_active_queries_of_that_key(db, key, action, running):
    other = issue_key(db)
    first, second = submit(db, key), submit(db, other)
    task, other_task = first.agent_task, second.agent_task
    token_id, query_id = key.id, first.id
    if running:
        assert poll(db) == [task.id, other_task.id]
    if action == "revoke":
        integrations.revoke_looking_glass_token(token_id, db)
    elif action == "rotate":
        integrations.rotate_looking_glass_token(token_id, db)
    elif action == "delete":
        integrations.delete_looking_glass_token(token_id, db)
    else:
        change = {
            "disable": {"enabled": False},
            "remove_scope": {"scopes": [LOOKING_GLASS_NODE_READ_SCOPE]},
            "expire": {"expires_at": utc_now() - timedelta(seconds=1)},
        }[action]
        integrations.update_looking_glass_token(token_id, schemas.IntegrationApiTokenUpdate(**change), db)
    assert task.status == "cancelled" and task.finished_at is not None
    assert task.result["error_code"] == "permission_revoked"
    if action == "delete":
        assert db.get(models.IntegrationApiKey, token_id) is None
        assert db.get(models.LookingGlassQuery, query_id) is None
    else:
        assert first.status == "cancelled" and first.result is None
    if not running:
        assert poll(db) == [other_task.id]
    assert other_task.status == "running"
    with pytest.raises(HTTPException) as rejected:
        agent.agent_task_result(task.id, schemas.AgentTaskResultRequest(**IDENTITY, status="succeeded"), db)
    assert rejected.value.status_code == 409


@pytest.mark.parametrize("running", [True, False])
def test_natural_expiry_stops_both_dispatch_and_receiving_results(db, key, running):
    query = submit(db, key)
    task = query.agent_task
    if running:
        assert poll(db) == [task.id]
    key.expires_at = utc_now() - timedelta(seconds=1)
    db.commit()
    if running:
        with pytest.raises(HTTPException) as rejected:
            agent.agent_task_result(task.id, schemas.AgentTaskResultRequest(**IDENTITY, status="succeeded"), db)
        assert rejected.value.status_code == 409
    else:
        assert poll(db) == []
    assert query.status == task.status == "cancelled" and query.result is None


def test_rotation_between_authentication_and_admission_rejects_the_old_snapshot(db, key):
    db.refresh(key)
    db.expunge(key)
    integrations.rotate_looking_glass_token(key.id, db)
    with pytest.raises(LookingGlassApiError) as rejected:
        submit(db, key)
    assert rejected.value.status_code == 401
    assert db.scalar(select(func.count(models.AgentTask.id))) == 0


def test_completed_query_survives_revocation_but_cannot_be_read_with_that_credential(db, key):
    query = submit(db, key)
    task = query.agent_task
    assert poll(db) == [task.id]
    agent.agent_task_result(task.id, schemas.AgentTaskResultRequest(**IDENTITY, status="succeeded"), db)
    integrations.revoke_looking_glass_token(key.id, db)
    assert query.status == task.status == "succeeded"
    with pytest.raises(LookingGlassApiError) as rejected:
        looking_glass.get_looking_glass_query(query.public_id, key, db)
    assert rejected.value.status_code == 401


def test_missing_query_is_not_dispatched_and_invalid_association_cannot_cancel_control_tasks(db, key):
    orphan = models.AgentTask(node_id=1, queue="query", type="looking_glass.ping")
    ordinary = models.AgentTask(node_id=1, queue="control", type="wireguard.status")
    db.add_all([orphan, ordinary])
    db.flush()
    db.add(models.LookingGlassQuery(
        public_id="lgq_bad", api_key_id=key.id, node_id=1, operation="ping",
        request_fingerprint="bad", agent_task_id=ordinary.id,
    ))
    db.commit()
    integrations.revoke_looking_glass_token(key.id, db)
    assert ordinary.status == "pending"
    assert poll(db) == []
    assert orphan.status == "cancelled"


@pytest.mark.parametrize("fields", [{"name": "  "}, {"name": "bad\nline"}, {"scopes": []}, {"scopes": ["unknown"]}])
def test_token_metadata_cannot_be_blank_or_unspecified(fields):
    with pytest.raises(ValidationError):
        schemas.IntegrationApiTokenCreate.model_validate(
            {"name": "token", "scopes": [LOOKING_GLASS_NODE_READ_SCOPE], **fields},
        )


def test_lg_and_account_errors_do_not_echo_input_or_allow_caching(browser):
    prefix = LOOKING_GLASS_API_PREFIX
    credentials = browser.post(
        "/api/integrations/looking-glass/tokens", json={"name": "read", "scopes": [LOOKING_GLASS_NODE_READ_SCOPE]},
    ).raise_for_status()
    token = credentials.json()["token"]
    assert credentials.headers["cache-control"] == "no-store"
    headers = {"Authorization": f"Bearer {token}"}
    marker = "private-user-input"
    for response, status, code in [
        (browser.get(f"{prefix}/nodes/{marker}", headers=headers), 404, "node_not_found"),
        (browser.get(f"{prefix}/nodes/node_{2**63}", headers=headers), 404, "node_not_found"),
        (browser.get(f"{prefix}/nodes?cursor={2**63}", headers=headers), 400, "invalid_request"),
        (browser.get(f"{prefix}/{marker}"), 404, "not_found"),
        (browser.delete(f"{prefix}/nodes"), 405, "method_not_allowed"),
        (browser.get(f"{prefix}/nodes"), 401, "invalid_api_key"),
        (browser.post(f"{prefix}/nodes", content=b"x" * (THIRD_PARTY_BODY_LIMIT + 1)), 413, "request_too_large"),
    ]:
        assert response.status_code == status
        assert response.headers["cache-control"] == "no-store"
        assert response.json()["error"]["code"] == code
        assert marker not in response.text and token not in response.text
    for response in [
        browser.post("/api/auth/login", json={"username": "", "password": marker}),
        browser.patch("/api/settings", json={"new_password": marker}),
        browser.post("/api/integrations/looking-glass/tokens", json={"name": marker, "scopes": [marker]}),
    ]:
        assert response.status_code == 422
        assert response.headers["cache-control"] == "no-store"
        assert marker not in response.text
