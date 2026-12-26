"""Link42 主控应用的初始化、组件注册和兼容入口。"""

from __future__ import annotations

import logging
import os
import secrets
import tempfile
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from link42_common.agent_protocol import validate_agent_result_json
from link42_common.connection_types import CONNECTION_TYPE_GRE, GRE_TASKS, WIREGUARD_TASKS
from link42_common.diagnostics import scrub_text_for_log, summarize_task_payload, summarize_task_result
from link42_common.security import generate_token, hash_password, verify_token
from link42_common.version import CONTROLLER_VERSION
from sqlalchemy import inspect
from sqlalchemy.engine import make_url
from sqlalchemy.exc import IntegrityError
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import api_errors, database, models, operations, schemas, startup, telemetry
from .agent_releases import (
    AGENT_RELEASE_MANIFEST_MAX_BYTES, build_agent_upgrade_plan, load_agent_release_manifest,
)
from .api_errors import (
    LookingGlassApiError, looking_glass_api_error_handler, looking_glass_validation_error_handler,
)
from .config import settings
from .connection_state import gre_connection_status
from .connection_views import gre_connection_read
from .database import (
    SessionLocal, get_db, init_db, protect_sensitive_database_values, sqlite_database_path,
    transaction_savepoint,
)
from .file_paths import reject_symlink_components
from .gre_service import gre_task_payload, validate_manual_gre_payload
from .http_security import RequestBodyLimitMiddleware
from .import_candidates import mark_import_candidate_available_for_interface
from .interface_lifecycle import ensure_unique_interface_name
from .looking_glass_access import (
    LOOKING_GLASS_BIRD_ROUTE_SCOPE, LOOKING_GLASS_NODE_READ_SCOPE, require_looking_glass_api_key,
)
from .looking_glass_requests import LOOKING_GLASS_QUERY_QUEUE_LIMIT
from .managed_deployment import generate_preshared_key, generate_wireguard_keypair, require_node_endpoint
from .middleware_deployment import (
    require_mimic_install_supported, require_mimic_supported, require_udp2raw_supported,
)
from .monitoring import LINK_MONITOR_SAMPLE_LIMIT, delete_link_monitors_where, summarize_monitor
from .node_runtime import (
    is_node_online, node_read_with_runtime_status, refresh_node_runtime_status, require_agent,
    require_online_node, require_task_supported, touch_node_heartbeat, update_agent_metadata,
)
from .port_inventory import (
    create_port_inventory_entry, delete_port_inventory_entry, get_port_inventory,
    update_port_inventory_entry, update_port_inventory_range,
)
from .routes import API_ROUTERS
from .routes.account import (
    LOGIN_FAILURES, auth_me, login, login_endpoint, login_rate_key, login_retry_after, logout,
    record_login_failure,
)
from .routes.agent import (
    AGENT_TASK_POLL_SCAN_LIMIT, agent_heartbeat, agent_link_monitor_poll, agent_link_monitor_result,
    agent_poll, agent_register, agent_task_result,
)
from .routes.connections import (
    create_managed_connection, create_manual_connection, delete_connection, get_connection,
    list_node_connections, list_protocols, refresh_connection_status, start_connection, stop_connection,
    update_connection, update_manual_connection,
)
from .routes.downloads import (
    agent_release_sha256, download_agent_release, download_install_asset, download_install_script,
    download_udp2raw_install_asset, get_udp2raw_asset, list_agent_releases,
)
from .routes.health import health
from .routes.imports import (
    import_candidate, list_import_candidates, request_import_scan, take_over_imported_interface,
)
from .routes.integrations import (
    create_looking_glass_token, delete_looking_glass_token, list_looking_glass_tokens,
    revoke_looking_glass_token, rotate_looking_glass_token, update_looking_glass_token,
)
from .routes.interfaces import (
    create_interface, create_peer, delete_config_peer, delete_interface, get_config_peer, get_interface,
    list_interfaces, list_peers, put_config_peer, refresh_deployed_config, refresh_interface_status,
    start_interface, stop_interface, update_interface,
)
from .routes.looking_glass import (
    get_looking_glass_node, get_looking_glass_query, list_looking_glass_nodes,
    submit_looking_glass_bird_protocol_detail, submit_looking_glass_bird_protocols,
    submit_looking_glass_bird_route_lookup, submit_looking_glass_bird_routes_by_origin_as,
    submit_looking_glass_ping, submit_looking_glass_traceroute,
)
from .routes.managed_links import (
    create_managed_link, delete_managed_link, get_managed_link, start_managed_link, stop_managed_link,
    update_managed_link,
)
from .routes.monitors import (
    delete_link_monitor, get_connection_endpoint_link_monitor, get_interface_link_monitor,
    get_link_monitor_samples, update_link_monitor, upsert_connection_endpoint_link_monitor,
    upsert_interface_link_monitor,
)
from .routes.nodes import (
    _remove_node_records, create_node, delete_node, get_node, list_nodes, preview_node_retirement,
    retire_node, rotate_agent_token, update_node,
)
from .routes.plans import confirm_change_plan, get_change_plan, plan_apply
from .routes.plugins import (
    install_node_middleware, list_node_plugins, list_node_plugins_for_node, request_node_plugin_action,
)
from .routes.settings import (
    branding_logo_lock, get_branding, get_controller_settings, read_uploaded_logo, serve_uploaded_logo,
    update_controller_settings, upload_site_logo, uploaded_logo_path,
)
from .routes.tasks import get_agent_task_status
from .routes.topology import get_topology, reset_topology_layout, update_node_topology_position
from .routes.upgrades import get_agent_upgrade_plan, request_agent_upgrade
from .secret_store import load_master_key
from .storage_migration import sqlite_storage_is_current
from .system_settings import (
    ADMIN_USERNAME, DEFAULT_ADMIN_USERNAME, DEFAULT_SITE_LOGO_URL, DEFAULT_SITE_TITLE,
    SETTING_ADMIN_INITIAL_PASSWORD_PENDING, SETTING_ADMIN_PASSWORD_HASH, SETTING_ADMIN_USERNAME,
    SETTING_CONTROLLER_URL, SETTING_CONTROLLER_VERSION, SETTING_SITE_LOGO_URL, SETTING_SITE_TITLE,
    admin_username, get_setting, set_setting,
)
from .task_identity import config_identity
from .task_lifecycle import (
    expire_stale_running_agent_tasks, is_task_ready_for_poll, update_change_plan_task_status,
)
from .telemetry import configure_logging
from .topology import build_topology
from .web_access import (
    add_security_headers, is_api_auth_exempt, request_source_ip, require_api_authentication,
)
from .web_sessions import (
    SETTING_ADMIN_SESSION_HASH, SETTING_ADMIN_SESSION_ISSUED_AT, SETTING_ADMIN_SESSION_LAST_USED_AT,
    require_web_session, web_session_token_from_request,
)
from .wireguard_configs import set_unique_peer, should_delete_node_config_file
from .wireguard_middleware import (
    apply_udp2raw_to_peers, middleware_instance_name, mimic_endpoint_payloads, normalize_middleware_config,
    normalize_mimic_config, normalize_udp2raw_config, require_mimic_ip, require_udp2raw_ip,
    udp2raw_endpoint_payloads, udp2raw_instance_name, validate_udp2raw_port_conflicts,
)
from .wireguard_tasks import (
    cancel_pending_interface_deployment_tasks, cancel_pending_interface_tasks, create_interface_task,
    enqueue_interface_task_once, enqueue_interface_task_once_with_task, get_interface_task,
)


# 0.6 的 Python 集成也会从入口导入处理函数。保留显式导出，新代码直接依赖所属模块。
__all__ = [
    "ADMIN_USERNAME", "AGENT_RELEASE_MANIFEST_MAX_BYTES", "AGENT_TASK_POLL_SCAN_LIMIT", "API_ROUTERS",
    "CONNECTION_TYPE_GRE", "CONTROLLER_VERSION", "DEFAULT_ADMIN_USERNAME", "DEFAULT_SITE_LOGO_URL",
    "DEFAULT_SITE_TITLE", "GRE_TASKS", "LINK_MONITOR_SAMPLE_LIMIT", "LOGIN_FAILURES",
    "LOOKING_GLASS_BIRD_ROUTE_SCOPE", "LOOKING_GLASS_NODE_READ_SCOPE", "LOOKING_GLASS_QUERY_QUEUE_LIMIT",
    "LookingGlassApiError", "RequestBodyLimitMiddleware", "SETTING_ADMIN_INITIAL_PASSWORD_PENDING",
    "SETTING_ADMIN_PASSWORD_HASH", "SETTING_ADMIN_SESSION_HASH", "SETTING_ADMIN_SESSION_ISSUED_AT",
    "SETTING_ADMIN_SESSION_LAST_USED_AT", "SETTING_ADMIN_USERNAME", "SETTING_CONTROLLER_URL",
    "SETTING_CONTROLLER_VERSION", "SETTING_SITE_LOGO_URL", "SETTING_SITE_TITLE", "SessionLocal",
    "WIREGUARD_TASKS", "_remove_node_records", "add_security_headers", "admin_username", "agent_heartbeat",
    "agent_link_monitor_poll", "agent_link_monitor_result", "agent_poll", "agent_register",
    "agent_release_sha256", "agent_task_result", "api_errors", "app", "apply_udp2raw_to_peers", "auth_me",
    "branding_logo_lock", "build_agent_upgrade_plan", "build_topology",
    "cancel_pending_interface_deployment_tasks", "cancel_pending_interface_tasks", "config_identity",
    "configure_logging", "confirm_change_plan", "controller_lifespan", "controller_version_in_database",
    "create_app", "create_interface", "create_interface_task", "create_looking_glass_token",
    "create_managed_connection", "create_managed_link", "create_manual_connection", "create_node",
    "create_peer", "create_port_inventory_entry", "database", "database_target_for_log",
    "delete_config_peer", "delete_connection", "delete_interface", "delete_link_monitor",
    "delete_link_monitors_where", "delete_looking_glass_token", "delete_managed_link", "delete_node",
    "delete_port_inventory_entry", "download_agent_release", "download_install_asset",
    "download_install_script", "download_udp2raw_install_asset", "enqueue_interface_task_once",
    "enqueue_interface_task_once_with_task", "ensure_admin_credentials", "ensure_unique_interface_name",
    "expire_stale_running_agent_tasks", "generate_preshared_key", "generate_token",
    "generate_wireguard_keypair", "get_agent_task_status", "get_agent_upgrade_plan", "get_branding",
    "get_change_plan", "get_config_peer", "get_connection", "get_connection_endpoint_link_monitor",
    "get_controller_settings", "get_db", "get_interface", "get_interface_link_monitor",
    "get_interface_task", "get_link_monitor_samples", "get_looking_glass_node", "get_looking_glass_query",
    "get_managed_link", "get_node", "get_port_inventory", "get_setting", "get_topology",
    "get_udp2raw_asset", "gre_connection_read", "gre_connection_status", "gre_task_payload",
    "hash_password", "health", "import_candidate", "init_db", "install_node_middleware",
    "is_api_auth_exempt", "is_node_online", "is_task_ready_for_poll", "list_agent_releases",
    "list_import_candidates", "list_interfaces", "list_looking_glass_nodes", "list_looking_glass_tokens",
    "list_node_connections", "list_node_plugins", "list_node_plugins_for_node", "list_nodes", "list_peers",
    "list_protocols", "load_agent_release_manifest", "load_master_key", "login", "login_endpoint",
    "login_rate_key", "login_retry_after", "logout", "looking_glass_api_error_handler",
    "looking_glass_validation_error_handler", "mark_import_candidate_available_for_interface",
    "middleware_instance_name", "mimic_endpoint_payloads", "models", "mount_web_panel",
    "node_read_with_runtime_status", "normalize_middleware_config", "normalize_mimic_config",
    "normalize_udp2raw_config", "on_startup", "operations", "plan_apply", "preview_node_retirement",
    "protect_sensitive_database_values", "publish_initial_credentials", "put_config_peer",
    "read_uploaded_logo", "record_controller_version", "record_login_failure", "refresh_connection_status",
    "refresh_deployed_config", "refresh_interface_status", "refresh_node_runtime_status",
    "reject_symlink_components", "request_agent_upgrade", "request_import_scan",
    "request_node_plugin_action", "request_source_ip", "require_agent", "require_api_authentication",
    "require_looking_glass_api_key", "require_mimic_install_supported", "require_mimic_ip",
    "require_mimic_supported", "require_node_endpoint", "require_online_node", "require_task_supported",
    "require_udp2raw_ip", "require_udp2raw_supported", "require_web_session", "reset_topology_layout",
    "retire_node", "revoke_looking_glass_token", "rotate_agent_token", "rotate_looking_glass_token",
    "schemas", "scrub_text_for_log", "serve_uploaded_logo", "set_setting", "set_unique_peer", "settings",
    "should_delete_node_config_file", "sqlite_database_path", "sqlite_storage_is_current",
    "start_connection", "start_interface", "start_managed_link", "startup", "stop_connection",
    "stop_interface", "stop_managed_link", "submit_looking_glass_bird_protocol_detail",
    "submit_looking_glass_bird_protocols", "submit_looking_glass_bird_route_lookup",
    "submit_looking_glass_bird_routes_by_origin_as", "submit_looking_glass_ping",
    "submit_looking_glass_traceroute", "summarize_monitor", "summarize_task_payload",
    "summarize_task_result", "take_over_imported_interface", "telemetry", "touch_node_heartbeat",
    "transaction_savepoint", "udp2raw_endpoint_payloads", "udp2raw_instance_name", "update_agent_metadata",
    "update_change_plan_task_status", "update_connection", "update_controller_settings",
    "update_interface", "update_link_monitor", "update_looking_glass_token", "update_managed_link",
    "update_manual_connection", "update_node", "update_node_topology_position",
    "update_port_inventory_entry", "update_port_inventory_range", "upload_site_logo", "uploaded_logo_path",
    "upsert_connection_endpoint_link_monitor", "upsert_interface_link_monitor",
    "validate_agent_result_json", "validate_manual_gre_payload", "validate_udp2raw_port_conflicts",
    "verify_token", "web_session_token_from_request",
]


LOGGER_NAME = "link42.api"
logger = logging.getLogger(LOGGER_NAME)


@asynccontextmanager
async def controller_lifespan(_app: FastAPI):
    """在接受请求前完成数据库与凭据初始化。"""

    try:
        on_startup()
        yield
    finally:
        database.engine.dispose()


def mount_web_panel(application: FastAPI | None = None) -> None:
    """按配置挂载前端静态文件，让主控镜像可以单端口运行。"""

    panel = application if application is not None else app
    if not settings.web_dist_dir:
        return
    web_dist_dir = Path(settings.web_dist_dir)
    index_file = web_dist_dir / "index.html"
    assets_dir = web_dist_dir / "assets"
    if not index_file.exists():
        return
    if assets_dir.exists():
        panel.mount("/assets", StaticFiles(directory=assets_dir), name="web-assets")
    logo_file = web_dist_dir / "logo.png"
    if logo_file.exists():
        @panel.get("/logo.png", include_in_schema=False)
        def serve_web_logo() -> FileResponse:
            """返回默认站点 Logo。"""

            return FileResponse(logo_file)

    @panel.get("/", include_in_schema=False)
    def serve_web_index() -> FileResponse:
        """返回前端入口页面。"""

        return FileResponse(index_file, headers={"Cache-Control": "no-cache"})

    @panel.get("/{path:path}", include_in_schema=False)
    def serve_web_fallback(path: str) -> FileResponse:
        """为前端路由提供 index.html 兜底，同时不接管 API 路径。"""

        if path.split("/", 1)[0] in {"api", "third-party-api", "sh", "res", "assets"}:
            raise HTTPException(status_code=404, detail="not found")
        return FileResponse(index_file, headers={"Cache-Control": "no-cache"})


def publish_initial_credentials(password: str) -> Path:
    """仅在临时文件完整落盘后公开首次登录信息。"""

    password_path = Path(settings.config_dir) / "initial-admin-password"
    reject_symlink_components(password_path.parent)
    if password_path.is_symlink():
        raise RuntimeError("initial admin password path must not be a symbolic link")
    password_path.parent.mkdir(parents=True, exist_ok=True)
    reject_symlink_components(password_path.parent)
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=password_path.parent, prefix=f".{password_path.name}.", delete=False,
        ) as output:
            temporary_path = Path(output.name)
            os.fchmod(output.fileno(), 0o600)
            output.write(f"username={DEFAULT_ADMIN_USERNAME}\npassword={password}\n".encode("utf-8"))
            output.flush()
            os.fsync(output.fileno())
        temporary_path.replace(password_path)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
    return password_path


def ensure_admin_credentials() -> None:
    """首次启动时初始化管理员。凭据文件发布失败必须回滚，重启后才可重试。"""

    with SessionLocal() as db:
        if get_setting(db, SETTING_ADMIN_PASSWORD_HASH):
            if not get_setting(db, SETTING_ADMIN_USERNAME):
                set_setting(db, SETTING_ADMIN_USERNAME, DEFAULT_ADMIN_USERNAME)
                db.commit()
            return
        password = secrets.token_urlsafe(18)
        # 多 worker 同时启动时，只有成功插入密码行的 worker 能发布引导文件；
        # 其它 worker 看到主键冲突后直接读取已提交凭据，避免文件与数据库不匹配。
        try:
            with transaction_savepoint(db):
                db.add(models.SystemSetting(key=SETTING_ADMIN_PASSWORD_HASH, value=hash_password(password)))
                db.flush()
        except IntegrityError:
            db.expire_all()
            return
        set_setting(db, SETTING_ADMIN_USERNAME, DEFAULT_ADMIN_USERNAME)
        set_setting(db, SETTING_ADMIN_INITIAL_PASSWORD_PENDING, "1")
        set_setting(db, SETTING_CONTROLLER_URL, get_setting(db, SETTING_CONTROLLER_URL) or "")
        set_setting(db, SETTING_SITE_TITLE, get_setting(db, SETTING_SITE_TITLE) or DEFAULT_SITE_TITLE)
        set_setting(db, SETTING_SITE_LOGO_URL, get_setting(db, SETTING_SITE_LOGO_URL) or DEFAULT_SITE_LOGO_URL)
        db.flush()
        password_path = publish_initial_credentials(password)
        db.commit()
    logger.warning(
        "Link42 初始登录信息已写入受限文件 username=%s path=%s",
        DEFAULT_ADMIN_USERNAME,
        password_path,
    )


def controller_version_in_database() -> str | None:
    """读取数据库中记录的上次主控版本；旧库可能没有该设置。"""

    with SessionLocal() as db:
        if not inspect(db.get_bind()).has_table("system_settings"):
            return None
        return get_setting(db, SETTING_CONTROLLER_VERSION)


def record_controller_version() -> None:
    """记录当前主控版本，用于下次启动判断是否发生升级。"""

    with SessionLocal.begin() as db:
        set_setting(db, SETTING_CONTROLLER_VERSION, CONTROLLER_VERSION)


def database_target_for_log() -> str:
    """返回不含用户名和密码的数据库类型及目标摘要。"""

    url = make_url(settings.database_url)
    if url.get_backend_name() == "sqlite":
        return f"sqlite:{url.database or ':memory:'}"
    host = url.host or "local"
    port = f":{url.port}" if url.port else ""
    database = f"/{url.database}" if url.database else ""
    return f"{url.get_backend_name()}://{host}{port}{database}"


def on_startup() -> None:
    """应用启动时初始化数据库。"""
    logger.info(
        "Link42 主控启动 version=%s database=%s config_dir=%s web_dist_dir=%s log_level=%s",
        CONTROLLER_VERSION,
        database_target_for_log(),
        settings.config_dir,
        settings.web_dist_dir,
        settings.log_level,
    )
    path = sqlite_database_path()
    if path is None:
        load_master_key()
        init_db()
        ensure_admin_credentials()
        record_controller_version()
    else:
        with startup.startup_lock(path):
            startup.prepare_sqlite(path)
            ensure_admin_credentials()
    logger.info("Link42 主控启动完成 version=%s", CONTROLLER_VERSION)


def create_app() -> FastAPI:
    """组装 API、Web 认证与可选静态面板，保留单端口部署。"""

    configure_logging(settings.log_level)
    logging.getLogger("uvicorn.access").disabled = True
    application = FastAPI(title="Link42 API", version=CONTROLLER_VERSION, lifespan=controller_lifespan)
    application.add_exception_handler(StarletteHTTPException, api_errors.http_error_handler)
    application.add_exception_handler(LookingGlassApiError, looking_glass_api_error_handler)
    application.add_exception_handler(RequestValidationError, looking_glass_validation_error_handler)
    application.add_middleware(RequestBodyLimitMiddleware)
    origins = [item.strip() for item in settings.cors_allowed_origins.split(",") if item.strip()]
    application.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=bool(origins),
        allow_methods=["*"],
        allow_headers=["*"],
    )
    application.middleware("http")(require_api_authentication)
    telemetry.install(application)

    application.include_router(operations.router)
    for router in API_ROUTERS:
        application.include_router(router)
    # 面板的单页路由排在最后，避免覆盖 API、下载或插件路径。
    mount_web_panel(application)
    return application


app = create_app()
