"""The AIs answer from a local server, through their real Python packages."""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import main
from core import ai_engine, ai_providers, scope as scopes, settings
from core.scope import Scope
from core.ai_providers import PROVIDERS

OPENAI, CLAUDE = PROVIDERS["openai"], PROVIDERS["claude"]
ECHO = "Write-Output 'héllo'" if os.name == "nt" else "echo héllo"


def step(command=None, report=None):
    return json.dumps({"status": "complete" if report else "running", "command": command, "command_explanation": "why",
                       "analysis": "seen", "suggested_tools": [{"name": "x8", "reason": "more"}], "final_report": report})


def text(value):
    return {"type": "text", "text": value}


THOUGHT = {"type": "thinking", "thinking": "", "signature": "signed"}
SWITCH = {"type": "fallback", "from": {"model": "claude-opus-5-6"}, "to": {"model": "claude-opus-4-8"},
          "trigger": {"type": "refusal", "category": "cyber"}}


def claude_events(content, stop="end_turn", model="claude-opus-5-6"):
    usage = {"input_tokens": 1, "output_tokens": 1}
    yield {"type": "message_start", "message": {
        "id": "msg_1", "type": "message", "role": "assistant", "model": model, "content": [], "stop_reason": None,
        "stop_sequence": None, "usage": usage}}
    for index, block in enumerate(content):
        yield {"type": "content_block_start", "index": index,
               "content_block": {**block, "text": ""} if block["type"] == "text" else block}
        if block["type"] == "text":
            yield {"type": "content_block_delta", "index": index, "delta": {"type": "text_delta", "text": block["text"]}}
        yield {"type": "content_block_stop", "index": index}
    details = {"type": "refusal", "category": "cyber", "explanation": None} if stop == "refusal" else None
    yield {"type": "message_delta", "usage": usage,
           "delta": {"stop_reason": stop, "stop_sequence": None, "stop_details": details}}
    yield {"type": "message_stop"}


@pytest.fixture
def api(monkeypatch):
    """answers: what the server gives, in order. asked: what it received."""
    class Api:
        answers, asked, headers, status = [], [], [], 200

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            Api.asked.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            self.answer()

        def do_GET(self):
            self.answer()

        def answer(self):
            Api.headers.append(self.headers)
            given = Api.answers.pop(0) if Api.answers else {"error": {"message": "no"}}
            if isinstance(given, dict):
                kind, body = "application/json", json.dumps(given)
            else:
                kind, body = "text/event-stream", "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in given)
            self.send_response(Api.status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body.encode())))
            self.end_headers()
            self.wfile.write(body.encode())

        def log_message(self, *_):
            pass

    Api.answers, Api.asked, Api.headers = [], [], []
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    address = f"http://127.0.0.1:{server.server_port}"
    monkeypatch.setenv("ANTHROPIC_BASE_URL", address)
    monkeypatch.setenv("OPENAI_BASE_URL", address + "/v1")
    yield Api
    server.shutdown()
    server.server_close()


def openai_answer(content):
    return {"id": "1", "object": "chat.completion", "created": 1, "model": "gpt", "choices": [
        {"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": content}}]}


def scan(provider, model, folder):
    engine = ai_engine.AIEngine(provider, api_key="sk-example", model=model)
    return engine.run("127.0.0.1", {}, folder)


def test_claude_drives_a_scan(api, tmp_path):
    api.answers = [list(claude_events([THOUGHT, text(step(ECHO))])), list(claude_events([text(step(report="# Done"))]))]
    result = scan(CLAUDE, "claude-opus-5-6", tmp_path)
    assert (result["ai_report"], result["iterations"]) == ("# Done", 2)
    assert (tmp_path / "ai_scan" / "ai_report.md").read_text("utf-8") == "# Done"
    first, second = api.asked
    assert (first["model"], first["thinking"], first["fallbacks"]) == ("claude-opus-5-6", {"type": "adaptive"}, "default")
    assert first["output_config"]["format"]["schema"]["additionalProperties"] is False
    assert "temperature" not in first and "tools" not in first
    # The history only grows, with the thoughts as they came
    assert second["messages"][0] == first["messages"][0]
    assert second["messages"][1]["content"][0]["signature"] == "signed"
    assert "EXIT CODE: 0" in second["messages"][2]["content"] and "héllo" in second["messages"][2]["content"]
    assert "sk-example" in str(api.headers[0])


def test_chatgpt_drives_a_scan(api, tmp_path):
    api.answers = [openai_answer(step(ECHO)), openai_answer(step(report="# Done"))]
    assert scan(OPENAI, "gpt-4o", tmp_path)["ai_report"] == "# Done"
    assert [m["role"] for m in api.asked[1]["messages"]] == ["system", "user", "assistant", "user"]
    assert api.asked[0]["temperature"] == 0.15 and api.asked[0]["response_format"] == {"type": "json_object"}
    api.answers = [openai_answer(step(report="# Done"))]
    scan(OPENAI, "gpt-5", tmp_path)
    assert "temperature" not in api.asked[2]


def test_another_claude_can_finish_an_answer(api):
    whole = step(ECHO)
    api.answers = [list(claude_events([THOUGHT, text(whole[:20]), SWITCH, THOUGHT, text(whole[20:])], model="claude-opus-4-8")),
                   list(claude_events([text(whole)]))]
    chat = ai_providers.start_chat(CLAUDE, "sk-example", "claude-opus-5-6", "system")
    assert chat.ask("one") == whole
    chat.ask("two")
    assert [b["type"] for b in api.asked[1]["messages"][1]["content"]] == ["text", "fallback", "thinking", "text"]


def test_claude_says_why_it_stops(api):
    chat = ai_providers.start_chat(CLAUDE, "sk-example", "claude-haiku-5-5", "system")
    api.answers = [list(claude_events([], stop="schema_enforcement_failed")), list(claude_events([text("{}")]))]
    assert chat.ask("one") == "{}" and "fallbacks" not in api.asked[0]
    for stop, reason in (("refusal", r"declined.*\(cyber\)"), ("max_tokens", "max_tokens")):
        api.answers = [list(claude_events([text("{")], stop=stop))]
        with pytest.raises(RuntimeError, match=reason):
            chat.ask("next")


def test_models_that_a_key_can_use(api, monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "ENV_FILE", tmp_path / ".env")
    assert settings.list_models("claude")[0] == {"id": "claude-opus-5-6", "name": "Claude Opus 5.6"} and not api.headers
    (tmp_path / ".env").write_text("OPENAI_API_KEY=sk-a\nANTHROPIC_API_KEY=sk-b\n")
    names = ("gpt-5", "gpt-4o", "gpt-4o-2024-08-06", "gpt-4", "gpt-5-pro", "o3", "whisper-1", "gpt-4o-audio-preview", "gpt-6-sol")
    api.answers = [{"object": "list", "data": [
        {"id": name, "object": "model", "created": i, "owned_by": "openai"} for i, name in enumerate(names)]}]
    assert [m["id"] for m in settings.list_models("openai")] == ["gpt-6-sol", "o3", "gpt-4o", "gpt-5"]

    api.answers = [{"data": [{"id": "claude-new", "type": "model", "display_name": "Claude New",
                              "created_at": "2026-01-01T00:00:00Z"}], "has_more": False, "first_id": None, "last_id": None}]
    assert settings.list_models("claude") == [{"id": "claude-new", "name": "Claude New"}]
    api.status = 401
    for provider, company in (("openai", "OpenAI"), ("claude", "Anthropic")):
        with pytest.raises(ValueError, match=f"{company} refuses this API key"):
            settings.list_models(provider)


def test_only_the_active_ai_is_used(monkeypatch, tmp_path):
    used = {}
    monkeypatch.setattr(main, "run_audit", lambda **options: used.update(options))
    for name, value in {"ENABLE_AI": "true", "AI_PROVIDER": "claude", "OPENAI_API_KEY": "sk-openai",
                        "ANTHROPIC_API_KEY": "sk-claude", "ANTHROPIC_MODEL": "claude-sonnet-5-6"}.items():
        monkeypatch.setenv(name, value)
    run = ["-t", "example.com", "--output-dir", str(tmp_path)]
    main.main(run)
    assert (used["enable_ai"], used["ai_provider"], used["ai_api_key"], used["ai_model"]) == \
        (True, "claude", "sk-claude", "claude-sonnet-5-6")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "")
    assert not main.ai_enabled()  # the key of ChatGPT is not used instead
    main.main(run)
    assert used["enable_ai"] is False


def test_the_ai_scan_keeps_to_the_scope(api, tmp_path):
    scope = Scope(scopes.clean({
        "targets": ["https://app.example.com/"],
        "outOfScope": ["status.example.com"],
        "credentials": [{"url": "https://app.example.com/login", "login": "demo", "password": "Example-1"}],
        "rules": ["fuzz"],
        "forbidden": ["Mass fuzzing"],
    }))
    verb = "Write-Output" if os.name == "nt" else "echo"
    inside = f"{verb} 'creds demo:Example-1 for app.example.com'"
    api.answers = [
        openai_answer(step("nmap -p80 status.example.com")),   # out of scope → refused
        openai_answer(step("ffuf -u https://app.example.com/FUZZ")),  # forbidden → refused
        openai_answer(step(inside)),                           # in scope → runs
        openai_answer(step(report="# Done")),
    ]
    engine = ai_engine.AIEngine(OPENAI, api_key="sk-example", model="gpt-4o", scope=scope)
    result = engine.run("app.example.com", {}, tmp_path)
    assert result["ai_report"] == "# Done"

    turns = json.loads((tmp_path / "ai_scan" / "conversation.json").read_text("utf-8"))
    refused = [t["output"] for t in turns if t.get("exit_code") == -1]
    assert len(refused) == 2
    assert "status.example.com is out of scope" in refused[0]
    assert "Mass fuzzing is forbidden" in refused[1]
    assert any("creds demo" in (t.get("output") or "") for t in turns)  # the in-scope command ran

    brief = api.asked[0]["messages"][-1]["content"]
    assert "status.example.com" in brief and "demo" in brief and "Example-1" in brief  # the AI was told everything
    on_disk = (tmp_path / "ai_scan" / "conversation.json").read_text("utf-8")
    assert "Example-1" not in on_disk and "***" in on_disk  # but the password is hidden in the saved files


def test_commands_of_the_ai(tmp_path):
    several = "Write-Output \"a 'b'\" | Select-Object -First 1; exit 3" if os.name == "nt" else "echo \"a 'b'\" | head -n 1; exit 3"
    assert ai_engine._run_command(several) == ("a 'b'", 3)
    wait = f"& '{sys.executable}' -c 'import time; time.sleep(60)'" if os.name == "nt" else "echo before; sleep 60"
    output, code = ai_engine._run_command(wait, timeout=3)
    assert "[TIMEOUT]" in output and code == -1
