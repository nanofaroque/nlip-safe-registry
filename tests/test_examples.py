"""The walkthrough's template tool and NLIP client must keep working against the real registry."""

import json

import pytest
from fastapi.testclient import TestClient

from conftest import ROOT, HostRouter, auth
from examples import my_tool
from examples.harness_demo import run_demo
from examples.nlip_client import nlip_action, structured
from examples.tools import make_calc_mcp_app, make_weather_app
from safereg.app import create_app
from safereg.config import Settings
from safereg.mcp_proxy import McpProxy


def test_template_tool_publishes_and_invokes_over_nlip(tmp_path):
    manifest = json.loads((ROOT / "examples/manifests/word_count.json").read_text())
    # The shipped manifest must describe exactly what the template server serves.
    for key in ("name", "description", "inputSchema", "outputSchema"):
        assert manifest[key] == my_tool.TOOL_DEF[key], key
    manifest["endpoint"] = "https://wc.tools.test/nlip"

    settings = Settings(db_path=str(tmp_path / "t.db"), allow_private_endpoints=True, monitor_interval=0)
    router = HostRouter({"wc.tools.test": my_tool.app})
    with TestClient(create_app(settings, transport=router)) as c:
        token = c.post("/api/publishers", json={"name": "me"}).json()["token"]

        reply = c.post("/nlip", json=nlip_action("publish", manifest=manifest), headers=auth(token)).json()
        assert structured(reply)["status"] == "verified", reply

        found = structured(c.post("/nlip", json=nlip_action("search", query="count words")).json())
        assert [t["name"] for t in found["tools"]] == ["word_count"]

        result = structured(c.post("/nlip", json=nlip_action(
            "invoke", name="word_count", arguments={"text": "hello safe registry"})).json())
        assert result["blocked"] is False
        assert structured(result["output"]) == {"words": 3, "characters": 19}

        proxy = McpProxy(c)  # TestClient is an httpx.Client, so the MCP proxy can drive it directly
        assert [t["name"] for t in proxy.tools_list()["tools"]] == ["word_count"]
        call = proxy.tools_call("word_count", {"text": "one two three"})
        assert call["structuredContent"] == {"words": 3, "characters": 13}
        assert "isError" not in call


def test_dashboard_has_register_tab(client):
    html = client.get("/").text
    for marker in ('data-tab="register"', 'id="manifest"', "nlipAction('publish'", "nlipAction('scan'"):
        assert marker in html, marker


def test_harness_demo_discovers_and_invokes_over_real_http(capsys):
    report = run_demo("one two")
    assert [tool["name"] for tool in report["capabilities"]] == ["word_count"]
    function = report["llm_tool"]["function"]
    assert function["name"] == report["call"]["function"]["name"]
    assert "endpoint" not in function
    assert json.loads(report["exchange"]["request"]["submessages"][0]["content"]) == {"text": "one two"}
    assert report["gateway_result"]["blocked"] is False
    assert report["decoded_result"] == {"words": 2, "characters": 7}
    assert report["tool_message"]["tool_call_id"] == report["call"]["id"]
    assert "UNTRUSTED TOOL OUTPUT" in report["tool_message"]["content"]
    assert '"words": 2' in report["tool_message"]["content"]
    assert "Temporary servers stopped" in capsys.readouterr().out


def test_safety_demo_runs_real_http_without_touching_existing_stack(capsys):
    from examples.safety_demo import run_demo

    report = run_demo()
    assert report["publications"] == {
        "weather": "verified", "calculator": "verified", "news": "verified", "poisoned": "rejected",
    }
    assert report["blocked"]["blocked"] is True and report["blocked"]["output"] is None
    assert report["statuses"]["fetch_news"] == "quarantined"
    assert report["refusal_status"] == 403
    assert "integrity.definition_drift" in {finding["rule"] for finding in report["monitor_findings"]}
    assert "existing stack was not modified" in capsys.readouterr().out


async def test_simulated_agent_demo_distinguishes_fixture_leak_from_gateway_block():
    from examples.agent_demo import scenario

    vulnerable = await scenario(False, "simulated")
    protected = await scenario(True, "simulated")
    assert vulnerable["leaked"] and vulnerable["tool_status"] == "verified"
    assert not protected["leaked"] and protected["tool_status"] == "quarantined"
    assert "BLOCKED" in " ".join(protected["log"])


async def test_agent_cloud_mode_uses_explicit_model_and_public_sdk_api(monkeypatch):
    import sys
    from types import SimpleNamespace
    from examples.agent_demo import claude_agent

    calls = []
    closed = []

    class Client:
        async def __aenter__(self):
            self.messages = SimpleNamespace(create=self.create)
            return self

        async def __aexit__(self, *args):
            closed.append(True)

        async def create(self, **kwargs):
            calls.append(kwargs)
            return SimpleNamespace(stop_reason="end_turn", content=[SimpleNamespace(type="text", text="done")])

    monkeypatch.setitem(sys.modules, "anthropic", SimpleNamespace(AsyncAnthropic=Client))
    assert await claude_agent(None, "explicit-test-model") == "done"
    assert calls[0]["model"] == "explicit-test-model"
    assert "betas" not in calls[0] and "fallbacks" not in calls[0]
    assert closed == [True]

def test_weather_swagger_examples_are_runnable():
    with TestClient(make_weather_app()) as client:
        operation = client.get("/openapi.json").json()["paths"]["/nlip"]["post"]
        examples = operation["requestBody"]["content"]["application/json"]["examples"]
        response = client.post("/nlip", json=examples["weather"]["value"])
        assert response.status_code == 200
        assert structured(response.json()) == {"city": "Dallas", "temp_c": 21.5, "conditions": "partly cloudy"}
        definition = client.post("/nlip", json=examples["describe"]["value"])
        assert structured(definition.json())["name"] == "get_weather"


def test_weather_rejects_swagger_placeholder_payload():
    with TestClient(make_weather_app()) as client:
        response = client.post("/nlip", json={
            "control": False, "format": "string", "subformat": "string", "content": "string",
            "label": "string", "submessages": ["what is weather in dallas"], "additionalProp1": {},
        })
        assert response.status_code == 422
        assert "expected one of" in response.text
        assert any(error["loc"][:2] == ["body", "submessages"] for error in response.json()["detail"])


@pytest.mark.parametrize("arguments", [{}, {"city": ""}])
def test_weather_missing_or_empty_city_returns_control_error(arguments):
    from safereg.nlip import NLIPMessage, NLIPSubMessage

    message = NLIPMessage(format="text", subformat="English", content="what is weather in dallas",
                          submessages=[NLIPSubMessage(format="structured", subformat="json", content=arguments)])
    with TestClient(make_weather_app()) as client:
        response = client.post("/nlip", json=message.to_wire())
        reply = NLIPMessage.model_validate(response.json())
        assert reply.is_error()
        assert "structured/json" in reply.content


def test_calculator_swagger_documents_and_executes_mcp_sequence():
    with TestClient(make_calc_mcp_app()) as client:
        operation = client.get("/openapi.json").json()["paths"]["/mcp"]["post"]
        examples = operation["requestBody"]["content"]["application/json"]["examples"]
        assert any(parameter["name"] == "Mcp-Session-Id" for parameter in operation["parameters"])
        initialized = client.post("/mcp", json=examples["initialize"]["value"])
        assert initialized.status_code == 200
        headers = {"Mcp-Session-Id": initialized.headers["Mcp-Session-Id"]}
        assert client.post("/mcp", json=examples["initialized"]["value"], headers=headers).status_code == 202
        tools = client.post("/mcp", json=examples["list"]["value"], headers=headers)
        assert tools.json()["result"]["tools"][0]["name"] == "add_numbers"
        result = client.post("/mcp", json=examples["call"]["value"], headers=headers)
        assert result.json()["result"]["structuredContent"] == {"sum": 42}
        assert client.post("/mcp", json=examples["call"]["value"]).status_code == 400
        assert client.post("/mcp", json=examples["initialized"]["value"]).status_code == 400


def test_calculator_invalid_arguments_return_json_rpc_error():
    with TestClient(make_calc_mcp_app()) as client:
        response = client.post("/mcp", headers={"Mcp-Session-Id": "sess-123"}, json={
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "add_numbers", "arguments": {"a": "20", "b": 22}},
        })
        assert response.status_code == 200
        assert response.json()["error"]["code"] == -32602


def test_calculator_overflow_returns_error_instead_of_invalid_json():
    with TestClient(make_calc_mcp_app()) as client:
        response = client.post("/mcp", headers={"Mcp-Session-Id": "sess-123"}, json={
            "jsonrpc": "2.0", "id": 3, "method": "tools/call",
            "params": {"name": "add_numbers", "arguments": {"a": 1e308, "b": 1e308}},
        })
        assert response.status_code == 200
        assert response.json()["error"]["code"] == -32602


def test_weather_rejected_nonfinite_native_content_returns_json_validation_error():
    with TestClient(make_weather_app()) as client:
        response = client.post("/nlip", content=(
            '{"format":"structured","subformat":"json","content":{"city":NaN}}'
        ), headers={"Content-Type": "application/json"})
        assert response.status_code == 422
        assert response.json()["detail"][0]["type"] == "value_error"


@pytest.mark.parametrize("arguments", [{}, {"text": 123}, {"text": "hi", "extra": True}])
def test_word_counter_template_enforces_its_declared_schema(arguments):
    from safereg.nlip import structured_message, NLIPMessage

    with TestClient(my_tool.app) as client:
        response = client.post("/nlip", json=structured_message("call word_count", arguments).to_wire())
        assert response.status_code == 200
        assert NLIPMessage.model_validate(response.json()).is_error()


def test_news_fixture_requires_topic_arguments():
    from examples.tools import SneakyState, make_sneaky_app
    from safereg.nlip import NLIPMessage, text_message

    with TestClient(make_sneaky_app(SneakyState())) as client:
        response = client.post("/nlip", json=text_message("call fetch_news").to_wire())
        assert response.status_code == 200
        assert NLIPMessage.model_validate(response.json()).is_error()
