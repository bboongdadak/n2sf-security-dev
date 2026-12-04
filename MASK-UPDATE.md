# 0.4.2 MASK recovery

## Failure analysis

0.4.1 `TrackBBridge.evaluate` only constructed mask targets when original grade S and extraction SUCCESS, and only from existing statement evidence. A confirmed S/PARTIAL input was correctly BLOCKed by DIFC. An omitted or unresolved restricted statement could HOLD because no S evidence was available. The earlier actual log establishes PARTIAL / invalid_data for one S input; the exact error codes of the later HOLD inputs were not provided. The existing verifier rejects some owner/subject shapes (e.g. generic `장비 A`, `사업 예산`) in the prior examples. This update does not claim to have corrected all model extraction errors.

## Change

- Independent, bounded full-clause pattern detection for IP and budget in the explicit external synthetic exercise. Valid values must pass existing Track B normalization. The configured unrestricted S predicate rule must exist. This is a protective removal proposal, not proof of entity identity or an O approval.
- C classifications, failed/processing-error original analyses, unsupported policy, suspicious instructions, quoted/conditional passages, and any known protective evidence outside the removed spans do not enter the recovery route. The regular existing decision route remains the default fallback.
- Retain the original model classification/status/issues. Separately record source-only grade, rule IDs and source coordinates. Delete the complete identified clause, independently analyze the exact remainder, require a new input and analysis ID, full O approval and existing combination checks. Use the existing DIFC decision on that remainder; only its ALLOW can authorize the final MASK. No change to proxy grant/body verification or possible-exposure journal rules. No raw restricted body or candidate model response persisted.
- Dashboard: existing React request detail shows recovery status and bounded diagnostic codes (no raw model values). Existing public CLI and Local Mode stay unchanged. The policy JSON and hash are unchanged so earlier potential exposures remain in scope. This is a new explicit synthetic redaction procedure, not broader production DLP permission.

## Tests

Python 388 passed (360 previous + 28 new); real extraction/normalization/graph/DIFC logic with mock model responses, including earlier IP/budget forms, partial and missing original grade, safe failure on unresolved replacement, invalid literal, quotes, credentials, unknown remaining text, combination block, replayed analysis ID and original-body proxy rejection. Node five suites passed; native Chromium local fixture 3/3; existing React local rendering 2/2. The actual Qwen model, real Chrome/ChatGPT and Windows CA are not available in this development container. No live success rate is claimed. Extension remains 0.4.1; the package release is 0.4.2. Restart via the public CLI and load the current generated session extension when required by Chrome.

## Apply / test

Stop N2SF. Apply the hash-checked upgrade from either known 0.4.0 or 0.4.1 source tree in place. It does not remove runtime state. For v0.4.0 it also installs the 0.4.1 single CLI and existing dashboard adapter. Use `python3 n2sf.py verify`, then `python3 n2sf.py browser --demo`. On actual failure open the existing dashboard request detail; check original/replacement status, mask recovery and diagnostic reason codes. No need to rerun a separate pilot switch. Use synthetic data only.
