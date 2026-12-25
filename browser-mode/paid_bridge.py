"""Bind the university reviewer to the existing DIFC and one-use proxy grants."""
import asyncio
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
import time
from uuid import uuid4

from policy.decisions import decide
from schemas.decisions import (AggregationResult, BoundAnalysis, Classification, CombinationRisk,
                               DecisionRequest, DecisionResponse, GeneralClassification, RequestContext)
from security_engine.core.extraction.source import sentence_ends
from security_engine.engines.combination import live, prompts, semantic

from paid_history import PaidJournal, UnverifiedHistory
from pilot_contract import epoch, integration_enabled
from review_diagnostics import review_codes
from source_redaction import standalone_spans
from track_b_bridge import DEST, DEST_ID, redact


@dataclass
class PaidReview:
    request_id: str
    thread_id: str
    generation: str
    evidence: dict
    response: DecisionResponse
    approved: str | None = field(default=None, repr=False)
    previous: int = 0
    session: live.LiveSession | None = field(default=None, repr=False)
    ticket: str | None = field(default=None, repr=False)
    released: float | None = None
    reserve: Callable | None = field(default=None, repr=False)


def _reviewable(report, *, text_only=False):
    # Scope checks must succeed before an operator can resolve an evidence gap.
    reason = report.get('hold_reason')
    issues = report.get('issues', [])
    if report.get('general_review') == 'GENERAL_PERSONAL_DATA':
        # A suspected personal reference can require human review, never automatic release.
        return (text_only and reason == 'NO_VERIFIED_MATCH' and report.get('status') == 'UNRESOLVED'
                and report.get('grade') is None and report.get('claim_count') == 0
                and report.get('hits') == [] and report.get('pending') == [] and report.get('issues') == [])
    if issues:
        if reason == 'UNVERIFIED_EVIDENCE' and report.get('general_review') == 'GENERAL_CLAIMS_PRESENT':
            allowed = {'MISSING_EVIDENCE', 'UNRESOLVED_STATE', 'ATTRIBUTION_CONFLICT', 'COMPETING_OWNER'}
        elif reason == 'UNVERIFIED_PARAPHRASE':
            allowed = {'SOURCE_REVIEW_REQUIRED'}
        elif reason == 'PUBLIC_PROOF_INCOMPLETE':
            allowed = {'MISSING_PUBLIC_PROOF'}
        else:
            return False
        if not set(issues) <= allowed:
            return False
    return (report.get('grade') is None and reason in {
        'NO_VERIFIED_MATCH', 'GENERAL_NOT_PUBLIC', 'UNVERIFIED_EVIDENCE', 'UNVERIFIED_PUBLIC_SCOPE',
        'ANONYMITY_REVIEW', 'UNVERIFIED_PARAPHRASE', 'PUBLIC_PROOF_INCOMPLETE', 'PREDICATE_REVIEW'
    } and report.get('general_review') in {
        None, 'GENERAL_OUTSIDE_CATALOG', 'GENERAL_UNCERTAIN', 'GENERAL_NOT_CONFIRMED',
        'GENERAL_MIXED_INTENT', 'GENERAL_UNVERIFIED_REFERENCE', 'GENERAL_CLAIMS_PRESENT',
        'GENERAL_EVIDENCE_INCOMPLETE'
    } and not any(h['confirmed'] and h['baseline'] in ('S','C') for h in report['hits']))


def _can_queue(row, *, text_only):
    if not row.get('_reserve') or row['action'] != 'HOLD' or row['signals']:
        return False
    if row['stage'] == 'INDIVIDUAL':
        return not row['issues'] and _reviewable(row['individual'], text_only=text_only)
    return bool(row['issues']) and set(row['issues']) <= {
        'REVIEW_DISAGREEMENT', 'MISSING_FACTS', 'MISSING_LINK_EVIDENCE', 'ATTRIBUTION_UNRESOLVED',
        'SOURCE_ATTRIBUTION_UNRESOLVED', 'CONFLICTING_MEMBERSHIP', 'CONFLICTING_REPORTS',
        'INCOMPLETE_REVIEW', 'PARTIAL_SCOPE', 'UNKNOWN_OUTCOME'
    }


def _summary(row, *, replacement=False):
    report = row['individual']
    summary = dict(analysis_id=str(uuid4()), analyzer_version='university-v0.4',
                   status='success' if report['grade'] or report.get('verified_general') else 'partial',
                   rules=sorted({hit['asset'] for hit in report['hits']}))
    if report.get('verified_general'):
        summary['general_category'] = report['category']
    if row['action'] == 'HOLD':
        issues = [*report.get('issues', []), *row['issues']]
        summary.update(review_codes(dict(report, issues=issues)))
        if summary['status'] == 'partial':
            summary.setdefault('hold_reason', 'CLASSIFICATION_UNRESOLVED')
            if replacement:
                summary['general_review'] = 'GENERAL_REPLACEMENT_DISABLED'
    return summary


def _targets(text, report):
    """Only remove complete sentences containing verified S evidence."""
    if report['grade'] != 'S' or report.get('pending') or report.get('issues'):
        return ()
    spans = [hit['span'] for hit in report['hits'] if hit['confirmed'] and hit['baseline'] == 'S']
    result = []
    start = 0
    for end in sentence_ends(text):
        if any(start <= a < b <= end for a, b in spans):
            result.append(text[start:end].strip())
        start = end
    return tuple(dict.fromkeys(result)) if len(result) <= 8 else ()


def _inspect(session, text, *, allow_general, attachment_input, before_send):
    # Keep the existing IP and budget rules ahead of any paid call.
    prompts.validate([text], single_ok=True)
    spans = list(standalone_spans(text, {'ip_address':'ip-address', 'budget':'budget'}))
    if spans:
        report = semantic._raw(text)
        if report['grade'] != 'C':
            report['grade'] = 'S'
            report['hits'].extend(dict(asset=rule, confirmed=True, baseline='S', span=(a, b))
                                  for a, b, rule in spans)
        return dict(individual=report, action='BLOCK', stage='INDIVIDUAL', grade=report['grade'],
                    signals=[], issues=[], ticket=None, payload=None, history_size=len(session.history))

    def reviewable(report):
        return _reviewable(report, text_only=attachment_input is None)

    return session.review(text, allow_general=allow_general, attachment_input=attachment_input,
                          before_send=before_send, reviewable=reviewable if allow_general else None)


def _blocked_reason(problem, default='paid_review_unavailable'):
    code = str(problem)
    if code in ('AUTH', 'AUTH_IN_INPUT', 'HTTP_401', 'HTTP_403'):
        return 'paid_auth_unavailable'
    if code in ('BUDGET_EXCEEDED', 'RESERVATION_OVERRUN', 'INVALID_CAP', 'UNPRICED_USAGE'):
        return 'paid_budget_exceeded'
    if code == 'TIMEOUT':
        return 'analysis_timeout'
    if code in ('INPUT_LIMIT', 'MALFORMED', 'INCOMPLETE', 'REFUSED', 'REVIEW_FAILED'):
        return 'paid_validation_failed'
    if code in ('integration_mode_changed', 'protection_lost', 'analysis_timeout'):
        return code
    if code.startswith(('HTTP_', 'LEDGER_')) or code in ('ERROR', 'INVALID_PLAN'):
        return 'paid_review_unavailable'
    return default


def _decide(review, principal, prompt, targets, replacement, row):
    evidence = review.evidence
    rid, thread = review.request_id, review.thread_id
    if row['stage'] == 'COMBINATION' and row['grade'] in ('S','C'):
        evidence['difc']['effective_grade'] = row['grade']
        return DecisionResponse(action='BLOCK', reason_code='combination_grade_restricted')
    if row['action'] == 'HOLD':
        if row['stage'] == 'COMBINATION':
            reason = 'combination_review_incomplete'
        elif row['individual'].get('hold_reason') in ('ANONYMITY_REVIEW','UNVERIFIED_PUBLIC_SCOPE'):
            reason = 'public_proof_required'
        else:
            reason = 'analysis_unresolved'
        if row['issues']:
            reason = _blocked_reason(row['issues'][0], reason)
        return DecisionResponse(action='HOLD', reason_code=reason)
    general = evidence['original'].get('general_category')
    if row['action'] == 'ALLOW':
        if (not row['ticket'] or row['payload'] != (replacement or prompt) or row['issues']
                or row['grade'] != (None if general else 'O')
                or row['history_size'] != evidence['combination']['history_count']
                or (row['history_size'] and row['combination'] != 'O')):
            return DecisionResponse(action='HOLD', reason_code='analysis_inconsistent')
    elif row['action'] != 'BLOCK' or row['grade'] not in ('S','C'):
        return DecisionResponse(action='HOLD', reason_code='analysis_inconsistent')

    def binding(version, body):
        if (version, body) not in ((1, prompt), (2, replacement)):
            return None
        part = 'original' if version == 1 else 'replacement'
        original = evidence[part + '_grade']
        if not original and not general:
            return None
        masking = bool(version == 1 and replacement)
        effective = None if masking else row['grade']
        classification = (GeneralClassification(status='GENERAL', category=general) if general else
                          Classification(original_grade=original, effective_grade=effective))
        return BoundAnalysis(
            body_version=version, prompt=body, confirmed_original_grade=original,
            mask_targets=targets if masking else (),
            result=AggregationResult(
                schema_version='0.1', request_id=rid, analysis_id=evidence[part]['analysis_id'],
                principal_id=principal, session_id=thread, destination_id=DEST_ID,
                direction='input', analysis_status='success',
                classification=classification,
                combination_risk=CombinationRisk(detected=False) if row['action']=='ALLOW' and not masking else None,
            ),
        )

    request = DecisionRequest(request_id=rid, destination=DEST, prompt=prompt, conversation_id=thread)
    context = RequestContext(request_id=rid, principal_id=principal, session_id=thread,
                             conversation_id=thread, permissions=frozenset({'external_llm.send'}))
    checked = decide(request, context, binding, allow_original_mask=True, allow_general=bool(general), masker=redact,
                     destination_registry={DEST: (DEST_ID, 'external_llm.send')})
    evidence['difc'].update(checked.record.model_dump(mode='json', exclude={'policy_id'}))
    return checked.response


def _record_join(evidence, row, history):
    if row['stage'] != 'COMBINATION':
        return
    assets = sorted({signal['asset'] for signal in row['signals']})
    refs = {i for signal in row['signals'] for i in signal['refs'] if 1 <= i <= len(history)}
    evidence['combination'].update(checked=row['action'] != 'HOLD', assets=assets)
    status = {'BLOCK':'block', 'ALLOW':'clear', 'HOLD':'hold'}[row['action']]
    evidence['graph'] = dict(status=status, rule_predicates=assets, matched_history_count=len(refs))
    evidence['related_requests'] = [
        dict(request_id=history[i-1][0], analysis_id=history[i-1][1]) for i in sorted(refs)
    ]
    evidence['related_analysis_ids'] = [r['analysis_id'] for r in evidence['related_requests']]


class PaidBridge:
    scoped_history = True
    paid = True

    def __init__(self, state, audit):
        self.state = Path(state)
        self.journal = PaidJournal(self.state, audit)
        self.lock = asyncio.Lock()
        self.threads = {}
        self.policy_id = semantic.policies()[1].policy_id

    def _session(self, review, history):
        # Keep confirmed history across idle periods, but never across runs.
        self.threads = {k:r for k,r in self.threads.items()
                        if r.generation == review.generation}
        if review.thread_id == review.request_id:
            return live.LiveSession()
        last = self.threads.get(review.thread_id)
        if not last or last.previous + 1 != review.previous:
            raise UnverifiedHistory('paid_history_unverified')
        session = last.session
        if last.ticket:
            delivered = bool(history and history[-1][0] == last.request_id)
            session.confirm(last.ticket, delivered=delivered,
                            sent_text=history[-1][2] if delivered else None)
            last.ticket = None
        if session.history != tuple(item[2] for item in history):
            raise UnverifiedHistory('paid_history_unverified')
        return session

    async def evaluate(self, prompt, generation, *, request_id, thread_id,
                       is_protected=None, attachment_input=None):
        started = time.monotonic()
        combination = dict(checked=False, assets=[], review_needed=False, history_count=0, calls=0)
        evidence = dict(engine='University v0.4', model=None, policy=self.policy_id,
                        destination=DEST_ID, original_grade=None, replacement_grade=None,
                        graph=None, combination=combination, related_requests=[],
                        difc=dict(policy_id='difc-university-v0.4', request_id=request_id))
        review = PaidReview(request_id, thread_id, generation, evidence,
                            DecisionResponse(action='HOLD', reason_code='paid_review_unavailable'))
        loop = asyncio.get_running_loop()
        active = True

        async def check_access():
            if not active or time.monotonic() >= started + 180:
                raise TimeoutError()
            if not integration_enabled(self.state) or epoch(self.state) != generation:
                raise UnverifiedHistory('integration_mode_changed')
            if is_protected and not is_protected():
                raise UnverifiedHistory('protection_lost')

        def before_send():
            # A timed-out worker may finish its current call, never start the next one.
            try:
                asyncio.run_coroutine_threadsafe(check_access(), loop).result(timeout=5)
            except UnverifiedHistory as exc:
                raise live.Blocked(str(exc)) from None
            except TimeoutError:
                raise live.Blocked('analysis_timeout') from None
            combination['calls'] += 1

        async def inspect(text, *, replacement=False):
            try:
                result = await asyncio.to_thread(
                    _inspect, review.session, text, allow_general=not replacement,
                    attachment_input=None if replacement else attachment_input, before_send=before_send
                )
            except ValueError as exc:
                if str(exc) in ('INPUT_GATE', 'SIZE', 'INPUT'):
                    part = 'replacement' if replacement else 'original'
                    evidence[part] = dict(status='partial', rules=[],
                                          hold_reason='INPUT_GATE' if str(exc)=='INPUT_GATE' else 'UNVERIFIED_INPUT')
                raise
            review.ticket = result['ticket']
            return result

        reason = None
        try:
            async with self.lock, asyncio.timeout(180):
                await check_access()
                history, review.previous = self.journal.history(thread_id, request_id)
                combination['history_count'] = len(history)
                review.session = self._session(review, history)
                row = await inspect(prompt)
                original = row['individual']
                evidence.update(original=_summary(row), original_grade=original['grade'])
                # Removing a sensitive attachment can leave only the question, hiding the original block.
                targets = () if attachment_input is not None else _targets(prompt, original)
                replacement = redact(prompt, targets) if targets else None
                if replacement:
                    # A replacement needs its own O approval and history check.
                    row = await inspect(replacement, replacement=True)
                    clean = row['individual']
                    evidence.update(replacement=_summary(row, replacement=True), replacement_grade=clean['grade'],
                                    mask_target_count=len(targets))
                _record_join(evidence, row, history)
                review.response = _decide(review, self.journal.principal, prompt, targets, replacement, row)
                if (review.response.action == 'HOLD' and not replacement
                        and _can_queue(row, text_only=attachment_input is None)):
                    await check_access()
                    review.reserve = row['_reserve']
                    evidence['review_history'] = [entry[0] for entry in history]
                if review.response.action in ('ALLOW', 'MASK'):
                    await check_access()
                    approved = review.response.masked_prompt if review.response.action == 'MASK' else prompt
                    if approved != row['payload'] or not review.ticket or row['action'] != 'ALLOW':
                        raise ValueError('invalid_approval')
                    review.approved = approved
        except UnverifiedHistory as exc:
            reason = str(exc)
        except live.Blocked as exc:
            reason = _blocked_reason(exc)
        except (TimeoutError, asyncio.CancelledError) as exc:
            # Do not reuse a session still owned by a cancelled worker.
            self.threads.pop(thread_id, None)
            if isinstance(exc, asyncio.CancelledError):
                raise
            reason = 'analysis_timeout'
        except (KeyError, IndexError, TypeError, ValueError):
            reason = 'paid_validation_failed'
        except Exception:
            # Exception messages from an upstream service may contain the input.
            reason = 'paid_review_unavailable'
        finally:
            active = False
        if reason:
            review.reserve = None
            review.response = DecisionResponse(action='HOLD', reason_code=reason)
            review.approved = None
        if not review.approved:
            self._discard(review)
        combination['review_needed'] = (review.response.action == 'HOLD' and
                                        (evidence['graph'] is not None or
                                         review.response.reason_code in ('paid_delivery_pending',
                                                                         'paid_history_unverified')))
        evidence['model'] = live.MODEL if combination['calls'] else None
        evidence['processing_ms'] = round((time.monotonic() - started) * 1000)
        evidence['difc'].update(action=review.response.action, reason_code=review.response.reason_code,
                                original_grade=evidence['original_grade'])
        try:
            self.journal.record(review)
        except Exception:
            self._discard(review)
            raise
        return review

    def resume(self, review):
        if (review.response.action != 'HOLD' or not review.reserve or self.lock.locked()
                or not integration_enabled(self.state) or epoch(self.state) != review.generation):
            raise ValueError('review_context_changed')
        history, previous = self.journal.history(review.thread_id, review.request_id)
        if previous != review.previous or [h[0] for h in history] != review.evidence['review_history']:
            raise ValueError('review_context_changed')
        if review.thread_id != review.request_id and self._session(review, history) is not review.session:
            raise ValueError('review_context_changed')
        self.journal.claim_approval(review)
        review.ticket, review.approved = review.reserve()
        review.reserve = None
        review.response = DecisionResponse(action='ALLOW', reason_code='admin_approved')

    def release(self, review):
        if not integration_enabled(self.state) or epoch(self.state) != review.generation:
            raise ValueError('integration_mode_changed')
        if not review.ticket or review.released is not None:
            raise ValueError('release_replay')
        self.journal.release(review)
        review.released = time.monotonic()
        self.threads[review.thread_id] = review
        if len(self.threads) > 16:
            del self.threads[min(self.threads, key=lambda k:self.threads[k].released)]

    @staticmethod
    def _discard(review):
        if review.ticket and review.released is None:
            review.session.confirm(review.ticket, delivered=False)
            review.ticket = None

    def abandon(self, review):
        self._discard(review)
        self.journal.abandon(review.request_id)


def create_paid_bridge(state, app):
    return PaidBridge(state, app.state.audit)
