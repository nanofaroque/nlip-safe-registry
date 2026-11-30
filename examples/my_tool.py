"""Template: a minimal NLIP tool server. Copy this file to build your own tool.

    uvicorn examples.my_tool:app --port 9010

An NLIP tool endpoint answers two kinds of POSTed NLIP messages:

* describe: {"control": true, "format": "text", "subformat": "English", "content": "describe"}
  Reply with an NLIP message whose first structured/JSON part is your MCP tool definition.
  The registry compares it to your manifest at publish time and on every monitor sweep.

* call:     {"format": "text", "subformat": "English", "content": "call word_count",
             "submessages": [{"format": "structured", "subformat": "JSON",
                              "label": "arguments", "content": "{\\"text\\": \\"...\\"}"}]}
  Reply with any NLIP message. Put the structured result in a structured/JSON submessage;
  the registry validates it against your outputSchema.
"""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI
from jsonschema import Draft202012Validator
from safereg.nlip import NLIPMessage, echo_tokens, error_message, structured_message, text_message
from safereg.web import install_validation_handler

# Must match the definition fields in examples/manifests/word_count.json, or publishing fails.
TOOL_DEF = {
    "name": "word_count",
    "title": "Word counter",
    "description": "Counts the words and characters in a piece of text.",
    "inputSchema": {
        "type": "object",
        "properties": {"text": {"type": "string", "description": "The text to count."}},
        "required": ["text"],
        "additionalProperties": False,
    },
    "outputSchema": {
        "type": "object",
        "properties": {"words": {"type": "integer"}, "characters": {"type": "integer"}},
        "required": ["words", "characters"],
    },
    "annotations": {"readOnlyHint": True},
}


def nlip_reply(request: NLIPMessage, text: str, data: Any = None, label: str | None = None) -> dict:
    response = structured_message(text, data, label=label) if data is not None else text_message(text)
    return echo_tokens(request, response).to_wire()


def arguments_of(msg: NLIPMessage) -> dict:
    return msg.first_structured() or {}


app = FastAPI(title="word_count NLIP tool")
install_validation_handler(app)


@app.post("/nlip")
async def nlip(msg: NLIPMessage) -> dict:
    if msg.control and msg.text().strip().lower() == "describe":
        return nlip_reply(msg, "word_count tool definition", TOOL_DEF, "tool-definition")

    arguments = arguments_of(msg)
    errors = list(Draft202012Validator(TOOL_DEF["inputSchema"]).iter_errors(arguments))
    if errors:
        return echo_tokens(msg, error_message(f"Invalid word_count arguments: {errors[0].message}")).to_wire()
    text = arguments["text"]
    result = {"words": len(text.split()), "characters": len(text)}
    return nlip_reply(msg, f"{result['words']} words, {result['characters']} characters.", result, "result")
