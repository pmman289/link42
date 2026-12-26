"""在真实页面上使用本地 axe-core 检查导航和主要表单。"""

from pathlib import Path

import pytest

from browser_workflows import browser as browser, engine as engine, panel as panel
from visual_workflows import network as network


@pytest.fixture(scope="module")
def axe_script():
    path = Path(__file__).parents[1] / "apps/web/node_modules/axe-core/axe.min.js"
    return path.read_text(encoding="utf-8") + "\n;true"


def audit(page, script, state):
    page.evaluate("document.fonts.ready")
    if not page.evaluate("Boolean(window.axe)"):
        page.evaluate(script)
    violations = page.evaluate("""async () => {
        const results = await axe.run(document, {runOnly: {
            type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'best-practice']
        }})
        return results.violations.map(v => ({
            rule: v.id, impact: v.impact, nodes: v.nodes.map(n => [n.target.join(' '), n.failureSummary])
        }))
    }""")
    assert not violations, (state, violations)


@pytest.mark.parametrize("panel", ["empty"], indirect=True)
def test_navigation_and_dialogs(network, axe_script):
    page = network
    page.set_viewport_size({"width": 1366, "height": 840})
    audit(page, axe_script, "overview")
    page.get_by_role("button", name="任务中心", exact=True).click()
    page.locator(".activityRow").first.wait_for()
    audit(page, axe_script, "tasks")
    page.get_by_role("button", name="链路监测", exact=True).click()
    page.locator(".directionReading").first.wait_for()
    audit(page, axe_script, "links")
    page.get_by_role("button", name="杭州 到 上海 的监测").click()
    page.locator(".monitorChart").wait_for()
    audit(page, axe_script, "monitor")
    page.keyboard.press("Escape")
    page.locator(".nodeHeader").first.click()
    page.locator(".nodeTitle h2").wait_for()
    audit(page, axe_script, "node")
    page.get_by_role("button", name="设置", exact=True).click()
    page.locator(".modalPanel").wait_for()
    audit(page, axe_script, "settings")
    page.keyboard.press("Escape")
    page.get_by_role("button", name="切换到夜间模式").click()
    page.get_by_role("button", name="网络概览", exact=True).click()
    page.set_viewport_size({"width": 375, "height": 812})
    page.locator(".topologyFlowNode").first.wait_for()
    audit(page, axe_script, "mobile-dark-overview")
    page.get_by_role("button", name="operator 的账户菜单").click()
    page.get_by_role("button", name="退出登录").click()
    page.locator(".loginPanel").wait_for()
    audit(page, axe_script, "mobile-login")
