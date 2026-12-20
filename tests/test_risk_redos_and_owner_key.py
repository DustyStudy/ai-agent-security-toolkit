"""Release review 0.25.0: the composition check is linear, and the risk window counts one person once."""

from __future__ import annotations

import time

from agentsec.gateway import Gateway
from agentsec.middleware.audit import MemorySink
from agentsec.middleware.risk import composition_hits
from tests.test_gateway import FakeUpstream, call, chat, write_config
from tests.test_output_active_content_and_risk import INJECTION, Clock


def test_a_long_run_of_letters_is_scanned_in_linear_time():
    # Was cubic: 2,000 letters took about 40 s, 5,000 did not finish.
    for text in ("a" * 200_000, "a1" + "a" * 200_000, "1" * 200_000):
        start = time.process_time()
        composition_hits([text])
        assert time.process_time() - start < 2.0


def test_digits_for_letters_still_fold_only_in_mixed_words():
    assert composition_hits(["0penPr0cess", "VirtualAll0cEx", "WriteProcessMem0ry"])
    assert not composition_hits(["PID 15455"])  # a number alone is not read as "lsass"


def test_risk_block_holds_for_every_letter_case_of_the_name(tmp_path):
    cfg = write_config(tmp_path, "risk:\n  threshold: 3\n  window_s: 600\n  action: block\n")
    app = Gateway(
        cfg,
        transport=FakeUpstream(),
        sink=MemorySink(),
        clock=Clock(),
        allow_unprotected_header_identity=True,
    )
    assert [call(app, body=chat(INJECTION))[0] for _ in range(3)] == [400, 400, 400]
    other_case = [(b"x-auth-request-user", b"ALICE"), (b"x-auth-request-groups", b"eng")]
    status, body = call(app, body=chat("hi"), headers=other_case)
    assert status == 429 and body["error"]["code"] == "risk_limited"
