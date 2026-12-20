"""Build the agentsec-litellm distribution next to the main wheel.

    python scripts/build_litellm_dist.py [--outdir dist]

The LiteLLM guardrail. It carries the ``litellm`` pin, so a LiteLLM upgrade does not ride on the
main release. The policy engine it calls (``agentsec.integrations.litellm_policy``) stays in the
main distribution because the gateway uses it too. See ``scripts/_split_dist.py``.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from _split_dist import ROOT, build  # noqa: E402

PATHS = [
    f"agentsec/integrations/{m}.py"
    for m in ("litellm", "litellm_gate", "litellm_preflight", "litellm_rag")
]
# Tested with this version. The one place to change it.
LITELLM_PIN = "litellm[proxy]==1.113.4"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--outdir", default="dist", help="where to write the sdist and wheel")
    args = parser.parse_args()
    build(
        "agentsec-litellm",
        "LiteLLM proxy guardrail for the AI Agent Security Toolkit.",
        "# agentsec-litellm\n\nThe agentsec guardrail for the LiteLLM proxy.\n"
        "Install with `pip install 'ai-agent-security-toolkit[litellm]'`.\n",
        PATHS,
        (ROOT / args.outdir).resolve(),
        extra_deps=[LITELLM_PIN],
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
