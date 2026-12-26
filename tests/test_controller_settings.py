"""启动配置只在边界解析，错误文本和对象摘要不得含口令或数据库凭据。"""

import base64
import os

import pytest
from pydantic import ValidationError

from link42_api.config import Settings
from link42_api import secret_store


@pytest.mark.parametrize("option, value", [
    ("database_url", "  "), ("config_dir", ""), ("agent_release_dir", "  "),
    ("install_asset_dir", "/"), ("install_asset_dir", "../other"), ("install_asset_dir", "/one/../other"),
    ("agent_offline_after_seconds", 0), ("login_concurrency", -5), ("sqlite_busy_timeout_ms", 2**31),
    ("web_session_idle_seconds", 59), ("web_session_absolute_seconds", 10),
    ("log_level", "FOO"), ("trusted_proxy_cidrs", "*"), ("web_cookie_secure", "sometimes"),
    ("cors_allowed_origins", "*"), ("cors_allowed_origins", "https://host.invalid/path"),
    ("cors_allowed_origins", "https://token@host.invalid"), ("cors_allowed_origins", "https://host.invalid:0"),
    ("cors_allowed_origins", "https://host.invalid?token"), ("cors_allowed_origins", "file:///etc"),
    ("cors_allowed_origins", "https://host.invalid:65536"), ("cors_allowed_origins", "https://*.example.org"),
])
def test_invalid_environment_is_rejected(option, value):
    with pytest.raises(ValidationError):
        Settings(_env_file=None, **{option: value})


def test_configuration_is_normalized_and_secrets_stay_private():
    config = Settings(
        _env_file=None, database_url="postgresql://example:sample-pass@server.internal/database",
        master_key="sample-not-a-real-master", admin_password="initial-test-value", log_level=" debug ",
        trusted_proxy_cidrs="127.0.0.1, 2001:db8::4/64",
        cors_allowed_origins="https://console.example.org/, http://[::1]:5173/",
    )
    assert config.log_level == "DEBUG"
    assert config.trusted_proxy_cidrs == "127.0.0.1/32,2001:db8::/64"
    assert config.cors_allowed_origins == "https://console.example.org,http://[::1]:5173"
    for value in ("sample-pass", "sample-not-a-real-master", "initial-test-value"):
        assert value not in repr(config) and value not in config.model_dump_json()


def test_key_precedence_and_read_only_mount(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("LINK42_MASTER_KEY", raising=False)
    monkeypatch.delenv("LINK42_MASTER_KEY_FILE", raising=False)
    key = tmp_path / "readonly.key"
    key.write_bytes(base64.urlsafe_b64encode(b"F" * 32))
    key.chmod(0o400)
    (tmp_path / ".env").write_text(f"LINK42_MASTER_KEY_FILE={key}\n")
    secret_store.load_master_key.cache_clear()
    try:
        with monkeypatch.context() as mount:
            mount.setattr(os, "fchmod", lambda *args: pytest.fail("private mount must remain read-only"))
            assert secret_store.load_master_key() == b"F" * 32
        secret_store.load_master_key.cache_clear()
        monkeypatch.setenv("LINK42_MASTER_KEY", base64.urlsafe_b64encode(b"E" * 32).decode())
        assert secret_store.load_master_key() == b"E" * 32
    finally:
        secret_store.load_master_key.cache_clear()
