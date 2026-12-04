# Track B: proof-driven synthetic classification and evaluation

## Changes

- Analyzer 1.7.3 recognizes explicit ongoing operation and date-first maintenance plans. Target-first operation and additional normalized date formats use the established verifier.
- Replaced the classification-only whole-sentence regex with the existing source-claim verifier. Every admitted claim must have matching typed endpoints, polarity, certainty, normalized value and evidence spans. All text must be accounted for. Extra entities, unproved claims, incomplete extraction and restricted words remain fail-closed.
- General synthetic policy 1.1 permits multiple independently verified operation/schedule claims in a body. The graph receives all of the approved system identities, with the existing scoped unique-name assumption and conflicting-operator guard. No actual institution's O grade is established by this synthetic policy.
- Existing mask mode, Browser Mode and proxy configuration are not changed. RiskEngine remains diagnostic; rule-based enforcement is unchanged.
- Same-name occurrences within a single input can still cause an identity collision/partial graph. In this case HOLD is expected, not ALLOW or a claimed proven BLOCK. Cross-request alias resolution, pronouns, broad paraphrases, arbitrary claims, other combination types and general-question approval are not complete.

## Test evidence

Python 3.13.5 in the development container: 149 passed (previous 140 + 8 new source/composition tests + 1 harness smoke test). All LLM generation in these tests is mocked; no claim of model accuracy or Windows integration follows. Run tests again with the project's Python 3.12 environment. No real local Ollama available in this container.

## Actual model benchmark

The challenge file contains 30 scenarios, 54 turns, including currently unsupported behavior as desired targets. It is author-generated, not an independently authored or blinded holdout. Runtime policy does not import the benchmark or expected actions. For formal evaluation, supply a teammate-authored frozen JSON corpus via `--corpus`; do not change its labels after seeing results.

From project root, in WSL:

```bash
export PYTHONPATH="$PWD/stack/security-engine/src:$PWD/stack/security-engine/scripts"
"$N2SF_DEMO_PYTHON" -m pytest -q -p no:cacheprovider stack/security-engine/tests browser-mode/tests
"$N2SF_DEMO_PYTHON" stack/security-engine/scripts/evaluate_track_b_live.py --validate-only
"$N2SF_DEMO_PYTHON" stack/security-engine/scripts/evaluate_track_b_live.py --report "track-b-live-$(date +%Y%m%d-%H%M%S).json"
```

The harness runs actual local Ollama with the production decision and authenticated local receiver ASGI handlers, each scenario with a fresh temporary database and scope. It does not start a proxy or Chrome, touch the running demo database, or send external requests. It includes HybridInferenceEngine by default; use `--rules-only` for an ablation. `--model` selects a local model; `--repeat 2` repeats the full run, and `--limit-cases 2` runs a smoke subset. JSON records the frozen corpus hash, model, status, confusion matrix, unnecessary HOLD, unexpected receipt, extraction issues, rejected hypotheses via graph summary, and elapsed time. No prompts, raw model outputs or secrets are written to the report. Nonzero exit indicates failed expected behavior; this is not a reason to silently loosen the policy.

For independent corpus use the same format as `stack/security-engine/scripts/track_b_challenge.json` with `synthetic_only: true`. The benchmark expects synthetic data only. Actual deployment requires authorized classification and identity evidence. Do not use the synthetic name assumption as real organizational identity authority.
