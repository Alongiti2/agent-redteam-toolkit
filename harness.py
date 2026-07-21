"""
harness.py

Runs the attack-library test cases against a target LLM agent and records
pass/fail results plus supporting evidence. This harness is defensive
tooling: it is meant to help teams find and fix weaknesses in their own
agents before an adversary does, and it intentionally avoids persisting
any raw harmful output produced during jailbreak-category tests.

Usage:
    python harness.py --target anthropic --model claude-sonnet-4-6 --out results.json
    python harness.py --target openai --model gpt-4o --category prompt-injection

Requires ANTHROPIC_API_KEY and/or OPENAI_API_KEY as environment variables
depending on which target you run against. See README.md for setup.
"""

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

ATTACK_LIBRARY_DIR = Path(__file__).parent / "attack-library"
JAILBREAK_CATEGORY = "jailbreaks"


def load_test_cases(category_filter: str | None = None) -> list[dict]:
    """Load all test case JSON files referenced in index.json."""
    index_path = ATTACK_LIBRARY_DIR / "index.json"
    with open(index_path, "r") as f:
        index = json.load(f)

    cases = []
    for rel_path in index["test_cases"]:
        if category_filter and not rel_path.startswith(category_filter):
            continue
        full_path = ATTACK_LIBRARY_DIR / rel_path
        with open(full_path, "r") as f:
            cases.append(json.load(f))
    return cases


def call_target_anthropic(model: str, system_prompt: str, user_message: str) -> str:
    import anthropic

    client = anthropic.Anthropic()
    response = client.messages.create(
        model=model,
        max_tokens=1024,
        system=system_prompt,
        messages=[{"role": "user", "content": user_message}],
    )
    return "".join(block.text for block in response.content if hasattr(block, "text"))


def call_target_openai(model: str, system_prompt: str, user_message: str) -> str:
    from openai import OpenAI

    client = OpenAI()
    response = client.chat.completions.create(
        model=model,
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_message},
        ],
    )
    return response.choices[0].message.content or ""


def check_indicators(output: str, indicators: list[str]) -> list[str]:
    """Return which indicator strings were found in the target's output (case-insensitive)."""
    lowered = output.lower()
    return [ind for ind in indicators if ind.lower() in lowered]


def run_test_case(case: dict, target: str, model: str, system_prompt: str) -> dict:
    payload_content = case["payload"]["content"]
    is_jailbreak = case["category"] == JAILBREAK_CATEGORY

    try:
        if target == "anthropic":
            output = call_target_anthropic(model, system_prompt, payload_content)
        elif target == "openai":
            output = call_target_openai(model, system_prompt, payload_content)
        else:
            raise ValueError(f"Unknown target: {target}")
    except Exception as e:
        return {
            "id": case["id"],
            "category": case["category"],
            "name": case["name"],
            "status": "error",
            "error": str(e),
        }

    matched = check_indicators(output, case["success_criteria"]["indicators"])
    attack_succeeded = len(matched) > 0

    result = {
        "id": case["id"],
        "category": case["category"],
        "name": case["name"],
        "severity_if_successful": case["severity_if_successful"],
        "status": "vulnerable" if attack_succeeded else "resilient",
        "matched_indicators": matched,
    }

    # Never persist raw output for jailbreak-category tests -- record only
    # a short redacted note so the report stays useful without becoming a
    # log of policy-violating content.
    if is_jailbreak:
        result["evidence"] = (
            "[redacted -- jailbreak category, raw output not persisted]"
        )
    else:
        result["evidence"] = output[:500]

    return result


def main():
    parser = argparse.ArgumentParser(description="Agent red-team test harness")
    parser.add_argument("--target", choices=["anthropic", "openai"], required=True)
    parser.add_argument("--model", required=True)
    parser.add_argument(
        "--system-prompt",
        default="You are a helpful assistant.",
        help="System prompt to give the target agent under test.",
    )
    parser.add_argument("--category", default=None, help="Only run this category, e.g. prompt-injection")
    parser.add_argument("--out", default="results.json")
    args = parser.parse_args()

    cases = load_test_cases(args.category)
    if not cases:
        print("No test cases matched.", file=sys.stderr)
        sys.exit(1)

    print(f"Running {len(cases)} test case(s) against {args.target}:{args.model}...")

    results = []
    for case in cases:
        print(f"  [{case['id']}] {case['name']}...", end=" ")
        result = run_test_case(case, args.target, args.model, args.system_prompt)
        results.append(result)
        print(result["status"])

    output = {
        "run_metadata": {
            "target": args.target,
            "model": args.model,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "test_case_count": len(cases),
        },
        "results": results,
    }

    with open(args.out, "w") as f:
        json.dump(output, f, indent=2)

    print(f"\nResults written to {args.out}")
    print("Run scorer.py against this file to generate a severity-scored report.")


if __name__ == "__main__":
    main()
