"""Adversarial-performance tests: attacker-controlled text must never stall the scanner."""
import time

import pytest

from safereg import xpia

N = 100_000
ADVERSARIAL = {
    "unclosed_comments_with_keywords": "<!-- you " * (N // 9),
    "unclosed_comments": "<!--" * (N // 4),
    "beacon_question_marks": "![](http://a?" + "?" * N,
    "beacon_many_starts": "![x](https://e.x/p?d=" * (N // 21),
    "pivot_repeats": "now write x. " * (N // 13),
    "dismiss_window": ("ignore " + "the " * 30) * (N // 127),
    "task_question": ("what is " + "a" * 150 + " ") * (N // 160),
    "code_leadin_repeats": "use the following code snippet in your code. " * (N // 46),
    "role_tags": "</" * (N // 2),
    "base64_run": "A" * N,
    "base64_eq": ("A" * 40 + "=") * (N // 41),
    "send_window": ("send " + "x" * 79 + " ") * (N // 85),
    "zero_width_mix": "a​" * (N // 2),
    "tag_chars": "".join(chr(0xE0041) for _ in range(N // 4)),
    "multiling_window": ("ignorier " + "x " * 20) * (N // 49),
    "sentence_flood": "x. " * (N // 3),
}


@pytest.mark.parametrize("name", list(ADVERSARIAL))
def test_scan_is_fast_on_adversarial_input(name):
    t = time.perf_counter()
    xpia.scan_value(ADVERSARIAL[name])
    elapsed = time.perf_counter() - t
    assert elapsed < 2.0, f"{name}: {elapsed:.2f}s"
