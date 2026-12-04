"""CLI and migration behavior without touching a real Windows CA or Ollama."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
from types import SimpleNamespace
import pytest

ROOT=Path(__file__).resolve().parents[2]
spec=importlib.util.spec_from_file_location('n2sf_cli',ROOT/'n2sf.py')
cli=importlib.util.module_from_spec(spec);spec.loader.exec_module(cli)


def test_help(capsys):
    with pytest.raises(SystemExit) as e: cli.main(['--help'])
    assert e.value.code==0
    assert 'browser' in capsys.readouterr().out


def test_configure_reuse(tmp_path,monkeypatch):
    monkeypatch.setattr(cli,'CONFIG',tmp_path/'runtime.json')
    monkeypatch.setattr(cli,'ROOT',tmp_path)
    for key in ('N2SF_BROWSER_PYTHON','N2SF_DEMO_PYTHON','N2SF_BROWSER_MITMDUMP','N2SF_VERIFY_MITMDUMP'):
        monkeypatch.delenv(key,raising=False)
    a=tmp_path/'python'; b=tmp_path/'mitmdump'
    for p in (a,b): p.write_text('#!/bin/sh\n'); p.chmod(0o700)
    cli.configure(argparse.Namespace(python=str(a),mitmdump=str(b)))
    assert cli.runtime()==(str(a),str(b))
    assert cli.CONFIG.stat().st_mode&0o077==0
    monkeypatch.setenv('N2SF_BROWSER_PYTHON','/explicit/python')
    assert cli.runtime(False)[0]=='/explicit/python'


def test_browser_requires_consent(monkeypatch):
    monkeypatch.setattr(cli.sys.stdin,'isatty',lambda:False)
    assert cli.main(['browser','--demo'])==1
    assert cli.main(['browser'])==1


@pytest.mark.parametrize('hybrid',[False,True])
def test_browser_one_command(monkeypatch,hybrid):
    monkeypatch.setattr(cli,'ask_consent',lambda _:None)
    monkeypatch.setattr(cli,'check_runtime',lambda:None)
    monkeypatch.setattr(cli,'ollama_model',lambda:cli.MODEL)
    monkeypatch.setattr(cli,'environment',lambda require=True:{})
    monkeypatch.setattr(cli,'browser_status',lambda:{'running':False})
    monkeypatch.setattr(cli,'active_local',lambda:[])
    monkeypatch.setenv('WSL_DISTRO_NAME','test')
    monkeypatch.setattr(cli.shutil,'which',lambda _: '/bin/mock')
    calls=[]
    def launch(args,**kwargs):
        calls.append(args);return SimpleNamespace(wait=lambda **_:0,poll=lambda:0)
    monkeypatch.setattr(cli.subprocess,'Popen',launch)
    cli.browser(argparse.Namespace(demo=True,accept_demo_risk=True,hybrid=hybrid))
    assert len(calls)==1 and '--track-b-demo' in calls[0] and ('--hybrid' in calls[0])==hybrid


def test_browser_interrupt_requests_graceful_stop(monkeypatch):
    monkeypatch.setattr(cli,'ask_consent',lambda _:None)
    monkeypatch.setattr(cli,'check_runtime',lambda:None)
    monkeypatch.setattr(cli,'ollama_model',lambda:cli.MODEL)
    monkeypatch.setattr(cli,'environment',lambda require=True:{})
    monkeypatch.setattr(cli,'browser_status',lambda:{'running':False})
    monkeypatch.setattr(cli,'active_local',lambda:[])
    monkeypatch.setenv('WSL_DISTRO_NAME','test')
    monkeypatch.setattr(cli.shutil,'which',lambda _: '/bin/mock')
    calls=[]; stopped=[False]
    class Process:
        def wait(self,**kw):
            if not stopped[0]: raise KeyboardInterrupt
            return 0
        def poll(self):return 0 if stopped[0] else None
    monkeypatch.setattr(cli.subprocess,'Popen',lambda *a,**kw:Process())
    def stop(*a,**kw): calls.append(a);stopped[0]=True
    monkeypatch.setattr(cli,'browser_script',stop)
    with pytest.raises(KeyboardInterrupt):cli.browser(argparse.Namespace(demo=True,accept_demo_risk=True,hybrid=False))
    assert calls==[('stop',)]
