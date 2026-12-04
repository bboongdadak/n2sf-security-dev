#!/usr/bin/env python3
"""Current-session opt-in. No tokens printed; repeated enable is idempotent."""
import argparse, hashlib, os, re, secrets
from pathlib import Path
from pilot_contract import epoch, MARKER, SESSION_MARKER, session_control_enabled, FOLLOWUP_MARKER, followups_enabled, INTEGRATION_MARKER, MOCK_MARKER, HYBRID_MARKER, integration_enabled, mock_enabled, hybrid_enabled
root=Path(__file__).resolve().parents[1]
state=Path.home()/'.local/state/n2sf-browser'/hashlib.sha256(os.fsencode(root)).hexdigest()[:16]
p=argparse.ArgumentParser()
p.add_argument('action',choices=['enable','disable','status'])
p.add_argument('--synthetic-only',action='store_true')
p.add_argument('--allow-session-control',action='store_true',help='Synthetic pilot only: forward genuine opaque session prepare body unchanged; not DLP-verified')
p.add_argument('--allow-followups',action='store_true',help='Synthetic only: continue a newly released chat in the same browser document')
p.add_argument('--track-b',action='store_true',help='Use actual Track B decision engine, no fixture verdicts')
p.add_argument('--accept-synthetic-external-policy',action='store_true',help='Only operator-authorized synthetic data for external ChatGPT exercise; not institutional public authority')
p.add_argument('--mock-fixtures',action='store_true',help='Old fixed fixture regression only; not integrated mode')
p.add_argument('--hybrid',action='store_true',help='Use Track B hybrid review in addition to rule inference; may HOLD')
a=p.parse_args()
def write_marker(path,value):
    if path.is_symlink(): raise SystemExit('Unsafe marker')
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as f:f.write(value)
if a.action=='enable':
    if not a.synthetic_only or a.track_b==a.mock_fixtures: p.error('Choose --synthetic-only and exactly one of --track-b or --mock-fixtures.')
    if a.track_b and not a.accept_synthetic_external_policy: p.error('Explicit --accept-synthetic-external-policy required.')
    if a.hybrid and not a.track_b: p.error('--hybrid requires --track-b.')
    if epoch(state) and ((a.track_b and not integration_enabled(state)) or (a.mock_fixtures and not mock_enabled(state)) or (a.track_b and a.hybrid!=hybrid_enabled(state))):
        p.error('Disable the previous mode before changing mode or hybrid settings.')
    token=(state/'ui-preflight.token').read_bytes().strip()
    if not re.fullmatch(rb'[a-f0-9]{64}',token): raise SystemExit('Start Browser Mode first.')
    generation=epoch(state)
    if generation is None:
        generation=hashlib.sha256(token).hexdigest()+':'+secrets.token_hex(16)
        write_marker(state/MARKER,generation)
    write_marker(state/(INTEGRATION_MARKER if a.track_b else MOCK_MARKER),generation)
    if a.hybrid: write_marker(state/HYBRID_MARKER,generation)
    if a.allow_session_control:
        write_marker(state/SESSION_MARKER,generation)
    if a.allow_followups:
        write_marker(state/FOLLOWUP_MARKER,generation)
    print('[OK] '+('Track B real-analysis synthetic external exercise' if a.track_b else 'Fixed-fixture regression')+' enabled for this running session only.')
    print('Synthetic followups:', 'enabled' if followups_enabled(state) else 'disabled')
    print('Opaque session control:', 'enabled (synthetic only)' if session_control_enabled(state) else 'disabled')
elif a.action=='disable':
    for name in (INTEGRATION_MARKER,MOCK_MARKER,HYBRID_MARKER): (state/name).unlink(missing_ok=True)
    (state/FOLLOWUP_MARKER).unlink(missing_ok=True)
    (state/SESSION_MARKER).unlink(missing_ok=True)
    (state/MARKER).unlink(missing_ok=True)
    print('[OK] Live pilot disabled.')
else:
    print('enabled' if epoch(state) else 'disabled')
    print('Decision mode:', 'track-b' if integration_enabled(state) else 'mock-fixtures' if mock_enabled(state) else 'inspection-only')
    print('Hybrid:', 'enabled' if hybrid_enabled(state) else 'disabled')
    print('Synthetic followups:', 'enabled' if followups_enabled(state) else 'disabled')
    print('Opaque session control:', 'enabled (synthetic only)' if session_control_enabled(state) else 'disabled')
