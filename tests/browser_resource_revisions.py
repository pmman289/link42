"""使用临时主控的另一事务模拟同时编辑，真实浏览器只授权打开时看到的版本。"""

import pytest
from playwright.sync_api import expect

from browser_web_forms import button, fixture_interface, select_interface, write_to
from browser_workflows import browser as browser, engine as engine, panel as panel
from link42_api import main, models


def conflict(page, request):
    assert request.status == 412
    assert request.request.headers["x-link42-if-revision"]
    expect(page.get_by_text("其他操作已更改或替换了这份配置", exact=False).first).to_be_visible()


@pytest.mark.expects_http_error("PATCH", "/api/nodes/1", 412)
def test_node_conflict_preserves_the_draft_and_external_update(panel):
    page = panel
    button(page, "编辑节点 杭州").click()
    dialog = page.get_by_role("dialog")
    region = dialog.locator("[name=region]")
    region.fill("本地草稿")
    with main.SessionLocal.begin() as db:
        db.get(models.Node, 1).region = "另一个会话"
    with page.expect_response(write_to("/api/nodes/1", "PATCH")) as edited:
        button(dialog, "保存节点").click()
    conflict(page, edited.value)
    expect(region).to_have_value("本地草稿")
    with main.SessionLocal() as db:
        assert db.get(models.Node, 1).region == "另一个会话"


@pytest.mark.expects_http_error("PATCH", "/api/wireguard/configs/1", 412)
def test_hidden_peer_key_change_invalidates_manual_edit(panel):
    page = panel
    page.set_viewport_size({"width": 390, "height": 844})
    with main.SessionLocal.begin() as db:
        db.add(fixture_interface())
    button(page, "刷新").click()
    dialog = select_interface(page, 1)
    draft = dialog.locator("[name=listen_port]")
    draft.fill("52003")
    with main.SessionLocal.begin() as db:
        db.get(models.WireGuardInterface, 1).peers[0].preshared_key_value = "fixture-hidden-secret"
    with page.expect_response(write_to("/api/wireguard/configs/1", "PATCH")) as edited:
        button(dialog, "保存配置修改").click()
    conflict(page, edited.value)
    expect(draft).to_have_value("52003")
    assert "fixture-hidden-secret" not in page.content()
    with main.SessionLocal() as db:
        item = db.get(models.WireGuardInterface, 1)
        assert item.listen_port == 51001 and item.peers[0].preshared_key_value == "fixture-hidden-secret"


@pytest.mark.expects_http_error("DELETE", "/api/wireguard/configs/1", 412)
def test_same_named_replacement_cannot_inherit_open_confirmation(panel):
    page = panel
    with main.SessionLocal.begin() as db:
        db.add(fixture_interface())
    button(page, "刷新").click()
    dialog = select_interface(page, 1)
    button(dialog, "删除配置").click()
    confirm = page.locator(".modalPanel.compactModal")
    expect(confirm).to_be_visible()
    with main.SessionLocal.begin() as db:
        old = db.get(models.WireGuardInterface, 1)
        db.delete(old)
        db.flush()
        db.add(fixture_interface())
    with page.expect_response(write_to("/api/wireguard/configs/1", "DELETE")) as removed:
        button(confirm, "仅删除 Link42 记录").click()
    conflict(page, removed.value)
    with main.SessionLocal() as db:
        replacement = db.get(models.WireGuardInterface, 1)
        assert replacement.name == "wg-east-1" and len(replacement.peers) == 1
def test_legacy_takeover_keeps_deployment_outcome_when_editor_changes_mode(panel):
    from sqlalchemy import select
    from link42_api import schemas
    from link42_api.routes import imports
    from link42_api.task_lifecycle import apply_task_outcome
    from test_import_paths import candidate

    row = candidate()
    with main.SessionLocal() as db:
        item = models.ImportCandidate(node_id=1, interface_name="wg0", path=row["path"], parsed=row["parsed"])
        db.add(item)
        db.commit()
        imports.import_candidate(1, schemas.ImportRequest(candidate_id=item.id), db)
    button(panel, "刷新").click()
    dialog = select_interface(panel, 1)
    button(dialog, "接管导入配置").click()
    expect(dialog.locator(".plan")).to_contain_text("待确认")
    with panel.expect_response(write_to("/api/change-plans/1/confirm")) as sent:
        button(dialog, "确认执行").click()
    assert sent.value.ok
    expect(dialog.locator("[name=listen_port]")).to_have_value("51234")
    expect(dialog.locator(".plan")).to_contain_text("已确认")
    with main.SessionLocal.begin() as db:
        task = db.scalar(select(models.AgentTask).where(models.AgentTask.change_plan_id == 1))
        task.status = "failed"
        task.result = {"error": "节点拒绝覆盖新文件"}
        db.flush()
        apply_task_outcome(db, task)
    expect(dialog.locator(".plan")).to_contain_text("失败", timeout=9000)
    expect(dialog.locator(".plan")).to_contain_text("节点拒绝覆盖新文件")
    assert "private-wg0" not in panel.content()
