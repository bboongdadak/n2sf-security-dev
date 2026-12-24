"""Bounded attachment handling. Document and media tools run locally."""
import base64
from pathlib import Path
import shutil
import sys
import zipfile

import pytest

from attachments import AttachmentError, MAX_CHARS, extract, metadata


def item(name, body):
    return {'path':name, 'data':base64.b64encode(body).decode()}


@pytest.mark.parametrize('name', ['../secret.txt', '/full/path.txt', 'D:\\name.txt', 'data//a.txt',
                                   'folder/\nname.txt', './x.txt'])
def test_only_relative_paths(name):
    with pytest.raises(ValueError):
        metadata([item(name,b'x')])


def test_two_files_are_included_in_order_without_changing_prompt():
    items=[item('가상/신청.txt','신청 기간\n새 줄\n'.encode()),item('공고.csv','공지,양식'.encode('cp949'))]
    files=metadata(items)
    combined=extract('  요약하세요  ',items,files)
    assert combined=='  요약하세요  \n\n[첨부 가상/신청.txt]\n신청 기간\n새 줄\n\n[첨부 공고.csv]\n공지,양식'
    assert files[0]['text']=='신청 기간\n새 줄\n'
    assert files[1]['size']==len('공지,양식'.encode('cp949'))


@pytest.mark.parametrize('path,body,reason',[
    ('bad.bin',b'unknown','attachment_unsupported'),
    ('bad.hwp',b'not hwp','attachment_format_mismatch'),
    ('bad.hwpx',b'not a zip','attachment_parse_failed'),
    ('empty.md',b'   ','attachment_empty'),
    ('large.txt',b'x'*MAX_CHARS,'attachment_too_long'),
    ('bad.txt',b'\0\x01','attachment_format_mismatch'),
])
def test_never_return_partial_or_opaque_data(path,body,reason):
    items=[item('good.txt',b'A'),item(path,body)]
    files=metadata(items)
    with pytest.raises(AttachmentError,match=reason):
        extract('질문',items,files)
    assert files[0]['status']=='extracted'


def test_document_cli_hwpx(tmp_path):
    if not Path(sys.executable).with_name('jdoc').is_file() and not shutil.which('jdoc'):
        pytest.skip('Run python3 n2sf.py setup-dlp before checking JDoc')
    path=tmp_path/'test.hwpx'
    with zipfile.ZipFile(path,'w') as archive:
        archive.writestr('mimetype','application/hwp+zip')
        archive.writestr('Contents/section0.xml','<hs:sec xmlns:hs="http://www.hancom.co.kr/hwpml/2011/section" '
                         'xmlns:hp="http://www.hancom.co.kr/hwpml/2011/paragraph"><hp:p><hp:run>'
                         '<hp:t>장학금 신청 시작</hp:t></hp:run></hp:p></hs:sec>')
    items=[item(path.name,path.read_bytes())]
    assert '장학금 신청 시작' in extract('요약',items,metadata(items))
