"""NLIP envelopes following sections 7.1–7.2 of the November 20, 2024 draft."""

from __future__ import annotations

import base64
import binascii
import json
import math
from typing import Any, Iterator

from pydantic import BaseModel, ConfigDict, Field, StrictBool, field_serializer, field_validator, model_validator

FORMATS = {"text", "token", "structured", "binary", "location", "generic", "redirect", "redirect response"}


def _invalid_constant(value: str) -> None:
    raise ValueError(f"{value} is not a JSON number")


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("JSON number exceeds the supported finite range")
    return number


def decode_json(value: str | bytes) -> Any:
    return json.loads(value, parse_constant=_invalid_constant, parse_float=_finite_float)


class NLIPMessage(BaseModel):
    model_config = ConfigDict(extra="allow", json_schema_extra={"examples": [{
        "control": True, "format": "text", "subformat": "English", "content": "describe",
    }]})

    control: StrictBool = False
    format: str = Field(description="Case-insensitive NLIP format: " + ", ".join(sorted(FORMATS)),
                        examples=["text"])
    subformat: str = Field(description="Language or content encoding, such as English, json, or uri.",
                           examples=["English"])
    content: Any
    label: str | None = None
    submessages: list[NLIPMessage] = Field(
        default_factory=list, description="Nested NLIP message objects, not plain strings.")

    @model_validator(mode="before")
    @classmethod
    def _legacy_and_draft_examples(cls, value: Any) -> Any:
        if not isinstance(value, dict):
            return value
        data = dict(value)
        if "messagetype" in data:
            legacy = data.pop("messagetype")
            if legacy not in (None, "control"):
                raise ValueError("unknown legacy messagetype")
            if legacy == "control":
                if data.get("control") is False:
                    raise ValueError("conflicting control and legacy messagetype")
                data["control"] = True
        kind = str(data.get("format", "")).lower().replace("_", " ")
        if kind == "error":
            data.update(control=True, format="text")
            data["submessages"] = [
                {"format": "structured", "subformat": "json",
                 "content": {"error": data.get("content", "")}},
                *(data.get("submessages") or []),
            ]
        elif kind in ("redirect", "redirect response") and data.get("control") is True:
            # The draft's redirect examples omit these otherwise-required fields.
            data.setdefault("subformat", "generic")
            data.setdefault("content", "")
        return data

    @field_validator("format")
    @classmethod
    def _known_format(cls, value: str) -> str:
        if value.lower().replace("_", " ") not in FORMATS:
            raise ValueError(f"unsupported NLIP format {value!r}; expected one of {', '.join(sorted(FORMATS))}")
        return value

    @model_validator(mode="after")
    def _content_and_controls(self) -> NLIPMessage:
        if self.kind in ("text", "binary") and not isinstance(self.content, str):
            raise ValueError(f"{self.kind} content must be a string")
        if self.kind == "structured" and self.subformat.lower() != "json" and not isinstance(self.content, str):
            raise ValueError("non-JSON structured content must be an encoded string or URI")
        if self.kind == "binary":
            try:
                base64.b64decode(self.content, validate=True)
            except binascii.Error as e:
                raise ValueError("binary content must be Base64 encoded") from e
        if self.kind == "structured" and self.subformat.lower() == "json":
            try:
                if isinstance(self.content, str):
                    decode_json(self.content)
                else:
                    json.dumps(self.content, allow_nan=False)
            except (TypeError, ValueError) as e:
                raise ValueError("structured/json content must contain valid JSON") from e
        try:
            json.dumps(self.model_extra, allow_nan=False)
            if self.kind != "structured" or self.subformat.lower() != "json":
                json.dumps(self.content, allow_nan=False)
        except (TypeError, ValueError) as e:
            raise ValueError("NLIP content and extensions must be JSON serializable and finite") from e
        if self.kind in ("redirect", "redirect response"):
            if not self.control:
                raise ValueError("redirect messages must set control to true")
            parts = self.submessages
            if len(parts) < 3 or parts[0].kind != "token" or parts[1].kind != "text":
                raise ValueError("redirect messages must start with token and text submessages")
            targets = parts[2:] if self.kind == "redirect" else parts[2::2]
            if any(p.kind != "structured" or p.subformat.lower() != "uri" for p in targets):
                raise ValueError("redirect targets must use structured/uri")
            if self.kind == "redirect" and len(parts) != 3:
                raise ValueError("redirect requires exactly three submessages")
            if self.kind == "redirect response" and (
                len(parts) < 4 or len(parts) % 2 or any(p.kind != "text" for p in parts[3::2])
            ):
                raise ValueError("redirect response requires URI/text response pairs")
        return self

    @field_serializer("content")
    def _encoded_json(self, value: Any) -> Any:
        if self.kind == "structured" and self.subformat.lower() == "json" and not isinstance(value, str):
            return json.dumps(value, ensure_ascii=False, allow_nan=False)
        return value

    @property
    def kind(self) -> str:
        return self.format.lower().replace("_", " ")

    def to_wire(self) -> dict[str, Any]:
        return self.model_dump(exclude_defaults=True)

    def parts(self) -> Iterator[NLIPMessage]:
        yield self
        for submessage in self.submessages:
            yield from submessage.parts()

    def structured_value(self) -> Any:
        if self.kind != "structured" or self.subformat.lower() != "json":
            return None
        return decode_json(self.content) if isinstance(self.content, str) else self.content

    def first_json_part(self) -> NLIPMessage | None:
        return next((p for p in self.parts() if p.kind == "structured" and p.subformat.lower() == "json"), None)

    def scan_payload(self) -> dict[str, Any]:
        data = self.to_wire()
        if self.kind == "structured" and self.subformat.lower() == "json":
            data["content"] = self.structured_value()
        if self.submessages:
            data["submessages"] = [part.scan_payload() for part in self.submessages]
        return data

    def first_structured(self) -> dict | None:
        for part in self.parts():
            value = part.structured_value()
            if isinstance(value, dict):
                return value
        return None

    def text(self) -> str:
        return "\n".join(p.content for p in self.parts() if p.kind == "text")

    def is_error(self) -> bool:
        return self.control and "error" in (self.first_structured() or {})


NLIPSubMessage = NLIPMessage


def echo_tokens(request: NLIPMessage, response: NLIPMessage) -> NLIPMessage:
    response.submessages.extend(p.model_copy(deep=True) for p in request.parts() if p.kind == "token")
    return response


def text_message(text: str, *, language: str = "English", label: str | None = None,
                 control: bool = False) -> NLIPMessage:
    return NLIPMessage(control=control, format="text",
                       subformat=language, content=text, label=label)


def structured_message(summary: str, data: Any, *, label: str | None = None) -> NLIPMessage:
    return NLIPMessage(
        format="text", subformat="English", content=summary,
        submessages=[NLIPSubMessage(format="structured", subformat="json", content=data, label=label)],
    )


def error_message(reason: str, data: Any = None) -> NLIPMessage:
    payload = {"error": reason}
    if isinstance(data, dict):
        payload.update(data)
    elif data is not None:
        payload["details"] = data
    msg = structured_message(reason, payload, label="error")
    msg.control = True
    return msg
