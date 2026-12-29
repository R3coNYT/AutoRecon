"""The AIs that can drive a scan: their keys, their models, and one conversation with each of them."""
import json
import logging
import os
import re
from dataclasses import dataclass

log = logging.getLogger("recon-audit")


@dataclass(frozen=True)
class Provider:
    id: str
    name: str
    company: str
    key_env: str
    model_env: str
    default_model: str
    """Offered until the company gives its own list, which needs a key: (id, name)"""
    models: tuple


PROVIDERS = {provider.id: provider for provider in (
    Provider("openai", "ChatGPT", "OpenAI", "OPENAI_API_KEY", "OPENAI_MODEL", "gpt-4o",
             tuple((name, name) for name in ("gpt-5.5", "gpt-5.4", "gpt-5.4-mini", "gpt-5", "gpt-4.1", "gpt-4o"))),
    Provider("claude", "Claude", "Anthropic", "ANTHROPIC_API_KEY", "ANTHROPIC_MODEL", "claude-opus-5-6",
             (("claude-opus-5-6", "Claude Opus 5.6"), ("claude-sonnet-5-6", "Claude Sonnet 5.6"),
              ("claude-haiku-5-5", "Claude Haiku 5.5"), ("claude-fable-5-2", "Claude Fable 5.2"))),
)}
DEFAULT_PROVIDER = "openai"


# ── Choice of the user, from .env ─────────────────────────────────────────────

def active(env=os.environ) -> Provider:
    """The only AI that scans use. Both can have a key."""
    return PROVIDERS.get(env.get("AI_PROVIDER", "").strip().lower(), PROVIDERS[DEFAULT_PROVIDER])


def key_of(provider: Provider, env=os.environ) -> str:
    return env.get(provider.key_env, "").strip()


def model_of(provider: Provider, env=os.environ) -> str:
    return env.get(provider.model_env, "").strip() or provider.default_model


# ── Models ────────────────────────────────────────────────────────────────────

# Models of OpenAI that cannot hold this conversation: other uses, other API, or no JSON answers
_OTHER_USE = re.compile(r"audio|realtime|tts|transcribe|image|search|instruct|codex|preview|research|-pro\b|-oss|"
                        r"^gpt-4$|^gpt-4-32k|^o1-mini|-\d{4}$|-\d{4}-\d\d-\d\d$")


def _openai_models(key: str) -> list:
    from openai import OpenAI
    found = sorted(OpenAI(api_key=key, timeout=20, max_retries=1).models.list(), key=lambda m: -(m.created or 0))
    return [{"id": m.id, "name": m.id} for m in found
            if re.match(r"gpt-|chatgpt-|o\d", m.id) and not _OTHER_USE.search(m.id)]


def _claude_models(key: str) -> list:
    from anthropic import Anthropic

    def usable(model) -> bool:
        can = model.capabilities
        return can is None or bool(can.thinking.types.adaptive.supported and can.structured_outputs.supported)
    # Newest first
    return [{"id": m.id, "name": m.display_name or m.id}
            for m in Anthropic(api_key=key, timeout=20, max_retries=1).models.list() if usable(m)]


def known_models(provider: Provider) -> list:
    return [{"id": id, "name": name} for id, name in provider.models]


def list_models(provider: Provider, key: str) -> list:
    """The models that this key can use. Free of charge. ValueError has a message for the user."""
    try:
        if provider.id == "openai":
            import openai as sdk
            found = _openai_models(key)
        else:
            import anthropic as sdk
            found = _claude_models(key)
    except ImportError:
        raise ValueError(f"The Python package of {provider.company} is not installed. Update the engine.") from None
    except (sdk.AuthenticationError, sdk.PermissionDeniedError):
        raise ValueError(f"{provider.company} refuses this API key.") from None
    except sdk.APIConnectionError:
        raise ValueError(f"{provider.company} cannot be reached.") from None
    except sdk.APIStatusError as e:
        raise ValueError(f"{provider.company} answered with error {e.status_code}.") from None
    if not found:
        raise ValueError(f"{provider.company} gives no usable model to this API key.")
    return found


# ── Conversations ─────────────────────────────────────────────────────────────

class OpenAIChat:
    def __init__(self, api_key: str, model: str, system: str):
        from openai import OpenAI
        self._client = OpenAI(api_key=api_key)
        self.model = model
        self._messages = [{"role": "system", "content": system}]
        # Reasoning models only accept their own temperature
        self._options = {"temperature": 0.15} if model.startswith(("gpt-4", "chatgpt-4", "gpt-3.5")) else {}

    def ask(self, text: str) -> str:
        self._messages.append({"role": "user", "content": text})
        response = self._client.chat.completions.create(
            model=self.model, messages=self._messages, response_format={"type": "json_object"}, **self._options)
        answer = response.choices[0].message.content or "{}"
        self._messages.append({"role": "assistant", "content": answer})
        return answer


def _object(**properties) -> dict:
    return {"type": "object", "properties": properties, "required": list(properties), "additionalProperties": False}


_TEXT, _TEXT_OR_NULL = {"type": "string"}, {"type": ["string", "null"]}
ANSWER = _object(
    status={"type": "string", "enum": ["running", "complete"]}, command=_TEXT_OR_NULL, command_explanation=_TEXT,
    analysis=_TEXT, suggested_tools={"type": "array", "items": _object(name=_TEXT, reason=_TEXT)},
    final_report=_TEXT_OR_NULL)

# These can decline a security question. The API then asks another model of Claude, within the same request.
_CAN_DECLINE = re.compile(r"claude-(fable-5|opus-5|sonnet-5-[56])")


class ClaudeChat:
    def __init__(self, api_key: str, model: str, system: str):
        from anthropic import Anthropic
        self._client = Anthropic(api_key=api_key)
        self.model = model
        self._messages = []
        self._options = {
            "model": model, "system": system, "max_tokens": 64000,
            "thinking": {"type": "adaptive"},
            "output_config": {"format": {"type": "json_schema", "schema": ANSWER}},
            # The whole conversation is sent again at each step: what did not change costs much less
            "cache_control": {"type": "ephemeral"},
        }
        if _CAN_DECLINE.match(model):
            self._options.update(betas=["server-side-fallback-2026-07-01"], fallbacks="default")

    def ask(self, text: str) -> str:
        self._messages.append({"role": "user", "content": text})
        for _ in range(2):  # the format can fail, and works when asked again
            with self._client.beta.messages.stream(messages=self._messages, **self._options) as stream:
                reply = stream.get_final_message()
            if reply.stop_reason != "schema_enforcement_failed":
                break
        if reply.stop_reason == "refusal":
            category = reply.stop_details and reply.stop_details.category
            raise RuntimeError(f"Claude declined to continue this scan{f' ({category})' if category else ''}. "
                               "Another model may accept it.")
        if reply.stop_reason != "end_turn":
            raise RuntimeError(f"Claude gave no complete answer ({reply.stop_reason}).")
        if reply.model != self.model and any(block.type == "fallback" for block in reply.content):
            log.info("[AI] %s declined this step, %s answered instead.", self.model, reply.model)
        self._messages.append({"role": "assistant", "content": _to_send_back(reply.content)})
        return _json_of(reply.content)


def _to_send_back(content: list) -> list:
    """All of it, except the thoughts of a model that was replaced in the middle of its answer."""
    last = max((i for i, block in enumerate(content) if block.type == "fallback"), default=0)
    return [block for i, block in enumerate(content)
            if i >= last or block.type not in ("thinking", "redacted_thinking")]


def _json_of(content: list) -> str:
    """The last text. When a model took over in the middle of the answer, it is in several parts."""
    texts = [block.text for block in content if block.type == "text"]
    for text in (texts[-1:], texts):
        try:
            json.loads("".join(text))
            return "".join(text)
        except ValueError:
            pass
    return "".join(texts)


def start_chat(provider: Provider, api_key: str, model: str, system: str):
    try:
        return (OpenAIChat if provider.id == "openai" else ClaudeChat)(api_key, model, system)
    except ImportError as e:
        raise ImportError(f"The Python package of {provider.company} is not installed. Update the engine.") from e
