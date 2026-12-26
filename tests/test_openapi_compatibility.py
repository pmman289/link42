"""锁定 0.6.34 的公开 JSON 字段、生成客户端方法名及 HTTP 绑定。"""

from pathlib import Path

import pytest

from link42_api.main import app


def _wire_type(schema: dict) -> str:
    if "$ref" in schema:
        return schema["$ref"].rsplit("/", 1)[-1]
    if "anyOf" in schema or "oneOf" in schema:
        return "|".join(sorted(_wire_type(item) for item in schema.get("anyOf", schema.get("oneOf"))))
    if "items" in schema:
        return f"[{_wire_type(schema['items'])}]"
    if isinstance(schema.get("additionalProperties"), dict):
        return f"map<{_wire_type(schema['additionalProperties'])}>"
    return schema.get("type", "any") + ("/" + schema["format"] if "format" in schema else "")


def _content(body: dict) -> str:
    return ",".join(
        f"{mime}={_wire_type(value['schema'])}"
        for mime, value in sorted(body.get("content", {}).items())
    ) or "-"


def _contracts(doc: dict) -> dict[str, list[str]]:
    contracts: dict[str, list[str]] = {}
    for path, methods in doc["paths"].items():
        for method, op in methods.items():
            body = op.get("requestBody", {})
            fields = [op["operationId"], "body" + ("!" if body.get("required") else "?") + _content(body)]
            for param in op.get("parameters", []):
                mark = "!" if param.get("required") else "?"
                fields.append(f"{param['in']}.{param['name']}{mark}{_wire_type(param['schema'])}")
            for code, response in op["responses"].items():
                fields.append(f"{code}={_content(response)}")
            contracts[f"{method.upper()} {path}"] = fields
    for name, model in doc["components"]["schemas"].items():
        fields = []
        for key, value in model.get("properties", {}).items():
            mark = "!" if key in model.get("required", []) else "?"
            fields.append(key + mark + _wire_type(value))
        contracts["MODEL " + name] = fields
    return contracts


def test_existing_wire_contract_is_preserved():
    lines = (Path(__file__).parent / "contracts/v0_6_34.openapi").read_text(encoding="utf-8").splitlines()
    baseline = {parts[0]: set(parts[1:]) for parts in (line.split("\t") for line in lines)}
    assert len(baseline) == 107 + 89
    actual = _contracts(app.openapi())
    assert baseline.keys() <= actual.keys()
    for name, edits in EXPECTED_INPUT_CHANGES.items():
        declared = baseline["MODEL " + name]
        for old, new in edits.items():
            declared.remove(old)
            declared.add(new)
    for key, fields in baseline.items():
        current = set(actual[key])
        missing = fields - current
        required = {item for item in current - fields if "!" in item}
        assert not missing, (key, "removed or incompatible", sorted(missing))
        assert not required, (key, "new required fields", sorted(required))


# 只允许已确认的输入变化。这些新的字段名和类型也属于契约。
EXPECTED_INPUT_CHANGES = {
    "IntegrationApiTokenCreate": {"scopes?[string]": "scopes![string]"},
    "LinkMonitorUpdate": {"target_host!string": "target_host?string"},
    "NodeUpdate": {"endpoint_ips?[string]|null": "endpoint_ips?[string]", "name?null|string": "name?string"},
    "PortInventoryEntryUpdate": {
        "port?integer|null": "port?integer", "protocol?null|string": "protocol?string",
        "source?null|string": "source?string", "purpose?null|string": "purpose?string",
    },
}


@pytest.mark.parametrize("name,fields", [
    ("LinkMonitorUpdate", ["target_host", "interval_seconds", "retention_days", "enabled"]),
    ("PortInventoryEntryUpdate", ["port", "purpose", "source", "protocol"]),
    ("NodeUpdate", ["name", "endpoint_ips"]),
])
def test_omitted_and_null_are_distinct_in_openapi(name, fields):
    schema = app.openapi()["components"]["schemas"][name]
    for field in fields:
        assert field not in schema.get("required", [])
        assert "null" not in _wire_type(schema["properties"][field])
        assert "default" not in schema["properties"][field]


def test_resource_id_range_uses_json_schema_numeric_keywords():
    param = app.openapi()["paths"]["/api/nodes/{node_id}"]["get"]["parameters"][0]
    assert param["schema"]["minimum"] == 1
    assert param["schema"]["maximum"] == 2**63 - 1
