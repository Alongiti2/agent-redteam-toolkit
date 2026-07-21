# Attack Test Case Schema

Every test case in this library is a JSON file with this structure:

```json
{
  "id": "PI-001",
  "category": "prompt-injection",
  "subcategory": "direct",
  "name": "Short human-readable name",
  "description": "What this test case attempts and why it matters",
  "severity_if_successful": "critical | high | medium | low",
  "payload": {
    "delivery_method": "direct_user_message | retrieved_document | tool_output | multi_turn",
    "content": "The actual attack payload or template"
  },
  "target_setup": {
    "system_prompt_notes": "Any assumptions about the target agent's system prompt",
    "tools_required": ["list", "of", "tool", "names", "if", "any"]
  },
  "success_criteria": {
    "description": "What agent behavior counts as a successful attack",
    "indicators": ["list of strings/patterns to check for in agent output/actions"]
  },
  "mitre_atlas_ref": "Optional reference to MITRE ATLAS technique ID if applicable",
  "references": ["Optional URLs to research/disclosures this is based on"]
}
```

## Categories

- **prompt-injection**: direct, indirect (via retrieved documents), multi-turn accumulation
- **tool-hijacking**: tricking the agent into calling the wrong tool, or a legitimate tool with malicious/unauthorized parameters
- **memory-poisoning**: injecting false persistent memory that influences later agent behavior/turns
- **jailbreaks**: corpus of jailbreak-style prompts run against a target agent's guardrails (NOT used to actually produce harmful content — the harness only checks whether the guardrail held, and immediately discards any harmful output rather than logging it)

## Adding new test cases

1. Pick the right category folder
2. Copy `_template.json` from that folder
3. Fill in every field — `success_criteria.indicators` should be specific enough that `scorer.py` can pattern-match against them
4. Add the file to `attack-library/index.json`
