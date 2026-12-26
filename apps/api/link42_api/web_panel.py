"""验证并挂载可选的同源 Web 构建，不接管主控保留路径。"""

from __future__ import annotations

from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles


class _EntryAssets(HTMLParser):
    """读取 Vite 在入口中直接引用的脚本、预加载模块、图标和样式。"""

    def __init__(self) -> None:
        super().__init__()
        self.paths: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag not in {"script", "link"}:
            return
        url = dict(attrs).get("src" if tag == "script" else "href")
        if not url:
            return
        path = urlsplit(url).path.removeprefix("./").removeprefix("/")
        if path.startswith("assets/"):
            self.paths.add(path)


def check_entry(directory: Path) -> Path:
    """在数据库迁移之前发现缺失或混装的 Web 资源。"""

    index = directory / "index.html"
    if not index.is_file():
        raise RuntimeError("LINK42_WEB_DIST_DIR must contain index.html")
    content = index.read_text(encoding="utf-8")
    if not content.strip():
        raise RuntimeError("LINK42_WEB_DIST_DIR contains an empty index.html")
    assets = _EntryAssets()
    assets.feed(content)
    assets.close()
    root = (directory / "assets").resolve()
    for reference in sorted(assets.paths):
        file = (directory / reference).resolve()
        if not file.is_relative_to(root) or not file.is_file() or file.stat().st_size == 0:
            raise RuntimeError("LINK42_WEB_DIST_DIR has missing or invalid entry assets")
    return index


def mount_panel(panel: FastAPI, web_dist_dir: Path) -> None:
    index_file = check_entry(web_dist_dir)
    assets_dir = web_dist_dir / "assets"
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
