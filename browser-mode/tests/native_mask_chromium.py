"""Optional local DOM fixture with real Chromium native input; no external page, no real extension API. Requires Playwright and Chromium.
Run directly with python, not pytest.
"""
from pathlib import Path
import os
import shutil
from playwright.sync_api import sync_playwright
CODE=(Path(__file__).resolve().parents[1]/'session-extension/guard.js').read_text(encoding='utf-8')
HTML='''<form id="composer"><div id="prompt-textarea" role="textbox" contenteditable="true" style="min-height:40px">synthetic</div><button type="submit" aria-label="보내기">Send</button></form>'''
with sync_playwright() as pw:
    browser=pw.chromium.launch(executable_path=os.environ.get('N2SF_TEST_CHROMIUM') or shutil.which('chromium'),headless=True,args=['--no-sandbox','--disable-dev-shm-usage'])
    for variant in ['native','dom_only','failed']:
        page=browser.new_page()
        page.set_content(HTML)
        page.evaluate('''variant => {
          window.testEvents=[];window.testSubmitted=[];window.testCalls=[];
          let draft='synthetic';const ed=document.querySelector('#prompt-textarea');
          ed.addEventListener('input',e=>{testEvents.push(e.isTrusted);if(e.isTrusted)setTimeout(()=>draft=ed.innerText,30);});
          document.querySelector('form').addEventListener('submit',e=>{e.preventDefault();testSubmitted.push(draft);});
          if(variant==='dom_only')document.execCommand=(c,u,t)=>{ed.innerText=t;return true;};
          if(variant==='failed')document.execCommand=()=>false;
          window.mockRuntime={id:'demo',onMessage:{addListener(){}},sendMessage:async m=>{testCalls.push(m.command);if(m.command==='guard-state')return {mode:'ON',reviewProtocol:1};if(m.command==='guard-start')return {state:'done',action:'MASK',reason_code:'synthetic_pilot_mask',may_submit:true,approved_prompt:'masked',grant_id:'a'.repeat(32)};return {cancelled:true};}};
        }''',variant)
        page.evaluate('''code=>{new Function('chrome','location',code)({runtime:window.mockRuntime},{origin:'https://chatgpt.com',href:'https://chatgpt.com/'});}''',CODE)
        page.wait_for_timeout(80)
        page.locator('button[aria-label="보내기"]').click()
        page.wait_for_timeout(500)
        info=page.evaluate('''()=>({events:testEvents,submitted:testSubmitted,editor:document.querySelector('#prompt-textarea').innerText,calls:testCalls})''')
        print(variant,info)
        if variant=='native':assert info['submitted']==['masked'] and info['events']==[True],info
        else: assert not info['submitted'],info
        page.close()
    browser.close()
