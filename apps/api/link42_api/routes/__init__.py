"""业务路由注册顺序。静态资源在所有 API 完成注册后挂载。"""

from ..port_inventory import router as inventory_router
from . import (
    account,
    agent,
    connections,
    downloads,
    health,
    imports,
    integrations,
    interfaces,
    looking_glass,
    managed_links,
    monitors,
    nodes,
    plans,
    plugins,
    settings,
    tasks,
    topology,
    upgrade_batches,
    upgrades,
)

API_ROUTERS = (
    health.router,
    account.router,
    settings.router,
    integrations.router,
    looking_glass.router,
    downloads.router,
    upgrades.router,
    upgrade_batches.router,
    nodes.router,
    topology.router,
    connections.router,
    interfaces.router,
    managed_links.router,
    monitors.router,
    imports.router,
    plans.router,
    tasks.router,
    agent.router,
    # 具体台账路径优先于通用插件动作。
    inventory_router,
    plugins.router,
)
