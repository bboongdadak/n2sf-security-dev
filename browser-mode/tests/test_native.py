import io
import json
import struct
import sys
from pathlib import Path
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'windows'))
from native_host import read_message,write_message,handle


def test_frame_roundtrip():
    b=io.BytesIO();write_message(b,{'command':'status'});b.seek(0)
    assert read_message(b)=={'command':'status'}

@pytest.mark.parametrize('frame',[b'',struct.pack('<I',5000),struct.pack('<I',3)+b'{}',struct.pack('<I',2)+b'xx'])
def test_invalid_frame(frame):
    with pytest.raises(ValueError):read_message(io.BytesIO(frame))

@pytest.mark.parametrize('message',[{'command':'exec','args':['whoami']},{'command':'start','other':'x'},[],{'command':'invalid'}])
def test_unapproved_command(message):
    with pytest.raises(ValueError):handle(message)
