"""Text hygiene for anything that flows from tools/files back into the prompt."""

from __future__ import annotations

import re

# Qwen-family chat-template control tokens. If a file or command output contains these
# literally, the tokenizer turns them into real control tokens and the text can forge
# turns or tool calls. Neutralise them with a zero-width joiner.
_CONTROL = re.compile(
    r"<\|(im_start|im_end|endoftext|vision_start|vision_end|image_pad|video_pad|"
    r"object_ref_start|object_ref_end|box_start|box_end|quad_start|quad_end|fim_prefix|"
    r"fim_middle|fim_suffix|fim_pad|repo_name|file_sep)\|>"
)
_TAGS = re.compile(r"</?(tool_call|tool_response|think|function|parameter)(?=[\s>=])")
_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*(\x07|\x1b\\)")
_CTRL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def clean(text: str) -> str:
    text = _ANSI.sub("", text)
    text = _CTRL_CHARS.sub("", text)
    text = _CONTROL.sub(lambda m: "<‍|" + m.group(1) + "|>", text)
    text = _TAGS.sub(lambda m: m.group(0)[0] + "‍" + m.group(0)[1:], text)
    return text


def truncate(text: str, limit: int) -> tuple[str, bool]:
    """Keep the head and tail of long output; the middle is usually the least useful."""
    if len(text) <= limit:
        return text, False
    head = int(limit * 0.6)
    tail = limit - head
    omitted = len(text) - head - tail
    lines_omitted = text[head : len(text) - tail].count("\n")
    return (
        text[:head]
        + f"\n\n[... {omitted} chars / ~{lines_omitted} lines omitted ...]\n\n"
        + text[-tail:],
        True,
    )
