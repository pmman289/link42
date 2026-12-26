"""主控在进程内生成密钥，按真实协议交叉核对，测试不运行 wg。"""

from base64 import b64decode

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from http_fixtures import browser as browser, register
from link42_api import managed_deployment as deployment
from link42_wireguard.parser import parse_wg_quick


def test_rfc7748_section_6_1_keypair_and_independent_psk(monkeypatch):
    # RFC 7748 6.1 的公开测试向量，不是部署凭据。
    sample = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
    expected = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    psk = bytes(range(255, 223, -1))
    material = iter((sample, psk))

    def random_bytes(size):
        assert size == 32
        return next(material)

    monkeypatch.setattr(deployment, "token_bytes", random_bytes)
    private, public = deployment.generate_wireguard_keypair()
    assert b64decode(private, validate=True) == bytes([0x70]) + sample[1:-1] + bytes([0x6A])
    assert b64decode(public, validate=True) == expected
    assert b64decode(deployment.generate_preshared_key(), validate=True) == psk


def test_managed_pair_delivers_only_the_correct_private_key_per_agent(browser, caplog, tmp_path):
    agents = [register(browser, f"site{i}", f"2001:db8::{i}") for i in (1, 2)]
    created = browser.post("/api/nodes/1/wireguard/managed-links", json={
        "peer_node_id": agents[1]["node_id"],
        "local_interface_name": "wg-east", "peer_interface_name": "wg-west",
        "local_tunnel_ips": ["fd42::1/128"], "peer_tunnel_ips": ["fd42::2/128"],
        "local_listen_port": 51111, "peer_listen_port": 52222,
        "local_endpoint_host": "2001:db8::1", "peer_endpoint_host": "2001:db8::2",
        "local_endpoint_port": 51111, "peer_endpoint_port": 52222,
    }).raise_for_status()
    configs = []
    for agent in agents:
        task, = browser.post("/api/agent/tasks/poll", json=agent).raise_for_status().json()["tasks"]
        assert task["type"] == "wireguard.apply_config"
        configs.append(parse_wg_quick(task["payload"]["config"]))
    left, right = configs
    assert left.private_key != right.private_key
    assert left.peers[0].endpoint == "[2001:db8::2]:52222"
    assert right.peers[0].endpoint == "[2001:db8::1]:51111"
    psk = left.peers[0].preshared_key
    assert psk == right.peers[0].preshared_key and len(b64decode(psk, validate=True)) == 32
    for local, remote in [(left, right), (right, left)]:
        raw = b64decode(local.private_key, validate=True)
        assert len(raw) == 32 and raw[0] & 7 == 0 and raw[31] & 192 == 64
        public = X25519PrivateKey.from_private_bytes(raw).public_key().public_bytes_raw()
        assert b64decode(remote.peers[0].public_key, validate=True) == public
    summary = browser.get("/api/tasks").raise_for_status().text
    raw_database = [file.read_bytes() for file in tmp_path.glob("test.db*")]
    assert raw_database
    for secret in (left.private_key, right.private_key, psk):
        assert secret not in summary + caplog.text + created.text
        assert all(secret.encode() not in data for data in raw_database)
