"""控制器公开资源及凭据文件的路径约束。"""

from __future__ import annotations

from pathlib import Path

from fastapi import HTTPException


def reject_symlink_components(path: Path) -> None:
    """拒绝受管路径中已存在的符号链接组件。"""

    current = Path(path.anchor or "/")
    parts = path.parts[1:] if path.is_absolute() else path.parts
    if not path.is_absolute():
        current = Path()
    for part in parts:
        current /= part
        try:
            if current.is_symlink():
                raise HTTPException(status_code=404, detail="managed path is invalid")
        except OSError as exc:
            raise HTTPException(status_code=404, detail="managed path is invalid") from exc
