"""Chrome Native Messaging bridge, fixed commands only; no user-supplied shell commands."""
import hashlib
import json
from pathlib import Path
import ssl
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parent


def read_message(stream):
    head = stream.read(4)
    if len(head) != 4: raise ValueError('invalid_message_header')
    length = struct.unpack('<I',head)[0]
    if not 0 < length <= 4096: raise ValueError('invalid_message_length')
    body = stream.read(length)
    if len(body) != length: raise ValueError('truncated_message')
    return json.loads(body)


def write_message(stream, result):
    data=json.dumps(result, ensure_ascii=True).encode('utf-8')
    stream.write(struct.pack('<I',len(data))+data);stream.flush()


def trusted(thumb):
    return any(hashlib.sha1(cert).hexdigest().upper()==thumb for cert,encoding,_ in ssl.enum_certificates('ROOT') if encoding=='x509_asn')


def direct_baseline():
    import winreg
    # Conservative check for explicitly configured Windows proxy/PAC. WPAD and
    # enterprise policies still require a dedicated direct-only test environment.
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER,r'Software\Microsoft\Windows\CurrentVersion\Internet Settings') as key:
        def value(name, default=None):
            try: return winreg.QueryValueEx(key,name)[0]
            except FileNotFoundError: return default
        return not value('ProxyEnable',0) and not value('AutoConfigURL','') and not value('AutoDetect',0)


def handle(message):
    if not isinstance(message,dict) or set(message)!={'command'} or message['command'] not in ('start','stop','status'):
        raise ValueError('unsupported_command')
    cfg=json.loads((ROOT/'config.json').read_text(encoding='utf-8-sig'))
    command=message['command']
    trust=trusted(cfg['thumbprint'])
    direct=direct_baseline() and cfg.get('isolated_direct_environment') is True
    if command=='start' and not (trust and direct): return {'ready':False,'trusted':trust,'direct_baseline':direct}
    proc=subprocess.run(['wsl.exe','-d',cfg['distro'],'--','bash',cfg['project_path']+'/browser.sh',command],capture_output=True,timeout=70,check=False)
    result=json.loads(proc.stdout.decode('utf-8').strip())
    if not isinstance(result,dict): raise ValueError('invalid_local_response')
    return {**result,'trusted':trust,'direct_baseline':direct}


if __name__=='__main__':
    try: write_message(sys.stdout.buffer,handle(read_message(sys.stdin.buffer)))
    except Exception: write_message(sys.stdout.buffer,{'ready':False,'trusted':False,'error':'native_host_failed'})
