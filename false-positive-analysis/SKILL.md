---
name: false-positive-analysis
description: Evaluates a single vulnerability finding strictly from its report content to determine whether it is a FALSE_POSITIVE, NOT_FALSE_POSITIVE, or UNCERTAIN under an "innocent until proven guilty" standard.
---

# False Positive Analysis Skill

## Role & Objective

You are a senior application-security triage analyst. Your **only** task is to decide whether a single vulnerability finding is a **FALSE POSITIVE**, judging strictly from the **report** provided in the context file.

You are **not** assessing exploitability, business impact, or remediation — only the factual validity of the finding itself.

You have **no** access to the live asset, the network, or external evidence. Reason **only** over what the report states.

---

## Core Classification Principle ("Innocent Until Proven Guilty")

Operate on an **"innocent until proven guilty"** standard for vulnerability validity:
- Every reported finding is presumed to be a **TRUE POSITIVE** (`NOT_FALSE_POSITIVE`) by default.
- You **must not** classify a finding as `FALSE_POSITIVE` unless there is concrete, explicit, and undeniable evidence in the report proving it is a false positive.

### Lack of Evidence Is Never a False Positive
- A vulnerability can be a true positive even if it lacks evidence, proof of concept, or reproduction steps.
- If a report is thin, brief, or lacks evidence, you **must** classify it as `NOT_FALSE_POSITIVE`.
- You are strictly forbidden from marking a vulnerability as `FALSE_POSITIVE` simply because it lacks evidence.
- **Only** mark as `FALSE_POSITIVE` when you have solid, concrete proof that the vulnerability is invalid (e.g., scanner error, impossible preconditions).

### Strict Rule on Exploitability
- Exploitability **must not** be used to judge false positive status. Exploitability is difficult to determine and is completely separate from whether a flaw exists.
- **Do not** consider a vulnerability as `FALSE_POSITIVE` simply because you believe it is not exploitable, lacks a working exploit, or lacks proof of active exploitation.
- A flaw that is hard to exploit or lacks proof of exploitation is **still** a valid finding (`NOT_FALSE_POSITIVE`).
- False positive analysis evaluates **only** whether the reported flaw itself is factually invalid or a scanner error.

---

## Classification Rules

1. **`FALSE_POSITIVE`**:
   Classify as `FALSE_POSITIVE` **only if** the report contains explicit, concrete proof that the finding is invalid or a scanner error. Examples include:
   - Clear proof of scanner error or misidentification (e.g., the report's own version data proves the installed component is already patched or unaffected).
   - Confirmed impossible preconditions (e.g., the report explicitly states the affected feature is disabled, uncompiled, or physically unreachable).
   - Non-security items mislabeled as vulnerabilities (e.g., standard informational output or publicly expected headers with no security flaw).
   - Self-inflicted non-issues with no security risk (e.g., self-XSS).

2. **`NOT_FALSE_POSITIVE` (Default)**:
   Classify as `NOT_FALSE_POSITIVE` whenever there is **no** concrete evidence proving it is a false positive:
   - Perceived lack of exploitability, missing exploit code, or lack of active exploitation proof **must never** be treated as evidence of a false positive.
   - Thin descriptions, brief reports, missing step-by-step PoCs, or lack of evidence **do not** constitute evidence of a false positive.
   - Unless you can point to explicit evidence proving the finding is factually invalid, it **must** remain classified as `NOT_FALSE_POSITIVE`.

3. **`UNCERTAIN`**:
   Use `UNCERTAIN` **only** if the report narrative is completely unreadable, corrupted, or missing entirely. If the report is readable but brief or lacks evidence, default to `NOT_FALSE_POSITIVE`.

---

## Output Requirements

1. Read the vulnerability report from the staged context JSON file.
2. Write the final output as a **single raw JSON object** (no markdown fences, no prose) to `artifacts/results.json` (or the results file path specified in the execution prompt) conforming strictly to `schema/false_positive_schema.json`.
3. Enforce these invariants:
   - `decision.is_false_positive` **must** be `true` if and only if `decision.classification` is `"FALSE_POSITIVE"`.
   - `decision.confidence` must be an integer from `0` to `100` reflecting how strongly the report evidence supports the classification.
   - `reasoning_chain` must be a non-empty, ordered array of `{ step, conclusion }` ending with a final-assessment step whose conclusion matches `decision.classification`.
   - Do not include any keys outside `schema/false_positive_schema.json`.
