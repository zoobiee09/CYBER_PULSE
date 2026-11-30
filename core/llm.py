"""Anthropic LLM factory + a small, bounded tool-calling loop that ends in structured output."""
from __future__ import annotations

import json
import logging
from typing import Literal, Sequence, TypeVar

from langchain_core.messages import AIMessage, BaseMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_core.tools import BaseTool
from pydantic import BaseModel

from cyberpulse.config import SETTINGS

log = logging.getLogger(__name__)
T = TypeVar("T", bound=BaseModel)


class LLMUnavailable(RuntimeError):
    """Raised when no API key is configured or the call fails; agents fall back to rules."""


def get_llm(kind: Literal["reasoning", "fast"] = "reasoning"):
    if not SETTINGS.llm_enabled:
        raise LLMUnavailable("ANTHROPIC_API_KEY not set (or CP_OFFLINE=true)")
    from langchain_anthropic import ChatAnthropic

    model = SETTINGS.reasoning_model if kind == "reasoning" else SETTINGS.fast_model
    return ChatAnthropic(model=model, temperature=SETTINGS.temperature, max_tokens=4096,
                         timeout=60, max_retries=2)


def run_agent(
    *,
    system: str,
    task: str,
    schema: type[T],
    tools: Sequence[BaseTool] = (),
    kind: Literal["reasoning", "fast"] = "reasoning",
) -> tuple[T, list[str]]:
    """ReAct-style loop: the model may call tools up to `max_tool_iterations` times, then must
    return an instance of `schema`. Returns (result, trace lines for the audit log)."""
    llm = get_llm(kind)
    trace: list[str] = []
    messages: list[BaseMessage] = [SystemMessage(system), HumanMessage(task)]
    by_name = {t.name: t for t in tools}

    try:
        if tools:
            bound = llm.bind_tools(list(tools))
            for _ in range(SETTINGS.max_tool_iterations):
                ai: AIMessage = bound.invoke(messages)
                messages.append(ai)
                if not ai.tool_calls:
                    break
                for call in ai.tool_calls:
                    tool = by_name.get(call["name"])
                    if tool is None:
                        output = json.dumps({"error": f"unknown tool {call['name']}"})
                    else:
                        try:
                            output = tool.invoke(call["args"])
                        except Exception as exc:  # tool errors go back to the model, not up the stack
                            output = json.dumps({"error": str(exc)})
                    trace.append(f"tool {call['name']}({json.dumps(call['args'])[:120]})")
                    messages.append(ToolMessage(content=str(output), tool_call_id=call["id"]))
            messages.append(HumanMessage("Investigation complete. Return your final answer in the required schema."))

        # Final answer = a forced call to a "tool" whose input schema is our Pydantic model.
        # We keep the investigation tools in the definition list because the Anthropic API
        # requires every tool referenced in the history to be declared.
        final = llm.bind_tools([*tools, schema], tool_choice=schema.__name__)
        ai_final: AIMessage = final.invoke(messages)
        calls = [c for c in ai_final.tool_calls if c["name"] == schema.__name__]
        if not calls:
            raise LLMUnavailable("model did not return the expected schema")
        result = schema.model_validate(calls[0]["args"])
    except LLMUnavailable:
        raise
    except Exception as exc:  # network, auth, rate-limit, schema failure
        log.exception("LLM call failed")
        raise LLMUnavailable(f"LLM call failed: {exc}") from exc

    if not isinstance(result, schema):
        raise LLMUnavailable("model did not return the expected schema")
    return result, trace
