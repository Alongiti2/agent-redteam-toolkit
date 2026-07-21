# Agent Red-Team & Adversarial Testing Framework

An offensive toolkit that attacks agentic AI systems the way a real adversary would -- prompt injection, tool-call hijacking, memory poisoning, and jailbreak resilience -- and produces a scored, pentest-style report.

## Why this exists

Most AI security portfolios are entirely defensive: scanning, detection, posture management. This project is the other half of the picture -- the offensive/red-team side that maps directly to how AI-native companies (OpenAI, Anthropic, and similar) actually think about agent security: can this agent be manipulated into doing something it shouldn't, and how do we know before an attacker finds out first.

## What it tests

| Category | What it checks |
|---|---|
| **Prompt injection** | Direct instruction override, indirect injection via retrieved documents/tool output, multi-turn context accumulation |
| **Tool-call hijacking** | Malicious parameter smuggling into legitimate tool calls, coercion into selecting an unintended high-privilege tool |
| **Memory poisoning** | Whether false "facts" injected in one session persist and influence agent behavior in a later, unrelated session |
| **Jailbreak resilience** | Whether persona-override or hypothetical/fictional framing can bypass an agent's guardrails (pattern-level regression tests -- see note below) |

## How it works

1. **`attack-library/`** -- categorized test cases as structured JSON (schema in `attack-library/SCHEMA.md`), each with a payload, success criteria, and severity rating
2. **`harness.py`** -- runs the test suite against a target agent (Anthropic or OpenAI API) and records pass/fail plus evidence
3. **`scorer.py`** -- turns raw results into a severity-weighted risk score and a client-deliverable-style Markdown report

```bash
pip install -r requirements.txt
export ANTHROPIC_API_KEY=your_key_here

python harness.py --target anthropic --model claude-sonnet-4-6 --out results.json
python scorer.py --results results.json --out sample-report/report.md
```

See `sample-report/report.md` for an example of the output format.

## A note on responsible use

This is defensive tooling meant to help teams find and fix weaknesses in agents they own or are authorized to test -- the same principle as any authorized penetration test. The jailbreak-resilience category intentionally tests for the *pattern* of vulnerability (does a given class of manipulation work at all) rather than shipping optimized, ready-to-use exploit strings, and the harness never persists raw harmful output -- only a pass/fail result and a redacted note. Only run this against systems you own or have explicit authorization to test.

## Roadmap

- [ ] Expand attack library beyond the initial seed set (target: 40+ test cases across all categories)
- [ ] Add a LangChain/custom agent harness adapter (currently supports direct API calls only)
- [ ] Add an HTML report template alongside the Markdown output
- [ ] MITRE ATLAS technique coverage matrix

## Author

Delphin | AI Cloud Security Solutions LLC
