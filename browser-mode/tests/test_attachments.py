"""Bounded attachment handling. Document and media tools run locally."""
import base64
import io
from pathlib import Path
import shutil
import sys
import zipfile

import pytest

from attachments import AttachmentError, MAX_CHARS, extract, metadata
from ocr_models import verified_models
from prepare_image import choose_text, reading_order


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


def hwpx(tmp_path, *sections):
    if not Path(sys.executable).with_name('jdoc').is_file() and not shutil.which('jdoc'):
        pytest.skip('Run python3 n2sf.py setup-dlp before checking JDoc')
    path=tmp_path/'test.hwpx'
    with zipfile.ZipFile(path,'w') as archive:
        archive.writestr('mimetype','application/hwp+zip')
        for i, text in enumerate(sections):
            archive.writestr(f'Contents/section{i}.xml','<hs:sec xmlns:hs="http://www.hancom.co.kr/hwpml/2011/section" '
                             'xmlns:hp="http://www.hancom.co.kr/hwpml/2011/paragraph"><hp:p><hp:run>'
                             f'<hp:t>{text}</hp:t></hp:run></hp:p></hs:sec>')
    return [item(path.name,path.read_bytes())]


def test_document_cli_hwpx(tmp_path):
    body='장학금 신청 학생의 학번은 20401234입니다.'
    items=hwpx(tmp_path,body)
    files=metadata(items)
    assert extract('요약',items,files)=='요약\n\n[첨부 test.hwpx]\n'+body
    assert files[0]['text'].rstrip('\n')==body


def test_hwpx_retains_sections_and_authored_page_labels(tmp_path):
    items=hwpx(tmp_path,'--- Page 1 ---','장학금 신청 시작','--- Page 2 ---')
    text=extract('요약',items,metadata(items))
    assert [line for line in text.splitlines()[3:] if line]==['--- Page 1 ---','장학금 신청 시작','--- Page 2 ---']


def test_hwpx_preserves_ambiguous_page_labels(tmp_path):
    items=hwpx(tmp_path,'본문\n\n\n--- Page 1 ---\n\n점검','중요 내용')
    text=extract('요약',items,metadata(items))
    assert '본문\n\n\n--- Page 1 ---\n\n점검' in text and '중요 내용' in text


@pytest.mark.parametrize('sections',[('',),('','','')])
def test_empty_hwpx_fails_even_with_page_header(tmp_path,sections):
    items=hwpx(tmp_path,*sections)
    with pytest.raises(AttachmentError,match='attachment_empty'):
        extract('요약',items,metadata(items))


def image_bytes(image, fmt, **kwargs):
    buf=io.BytesIO()
    image.save(buf,format=fmt,**kwargs)
    return buf.getvalue()


def require_ocr():
    pytest.importorskip('rapidocr')
    try:
        verified_models()
    except OSError:
        pytest.skip('Run python3 n2sf.py setup-dlp before checking image recognition')


@pytest.mark.parametrize('ext,fmt',[('PNG','PNG'),('jpg','JPEG'),('jpeg','JPEG'),('webp','WEBP'),
                                    ('gif','GIF'),('bmp','BMP')])
def test_local_image_ocr(ext,fmt):
    require_ocr()
    from PIL import Image, ImageDraw, ImageFont
    image=Image.new('RGB',(750,125),'white')
    font=ImageFont.load_default(size=52)
    ImageDraw.Draw(image).text((30,20),'TEST 2026',fill='black',font=font)
    name='안내.'+ext
    items=[item(name,image_bytes(image,fmt))]
    files=metadata(items)
    combined=extract('읽어 주세요',items,files)
    assert files[0]['kind']=='image' and files[0]['status']=='extracted'
    assert '2026' in files[0]['text']
    assert combined=='읽어 주세요\n\n[첨부 '+name+']\n'+files[0]['text']
    assert 'data' not in files[0]


def test_invalid_image_never_reaches_ocr():
    from PIL import Image
    blank=Image.new('RGB',(32,32),'white')
    animated=image_bytes(blank,'GIF',save_all=True,append_images=[Image.new('RGB',blank.size,'black')])
    for name,data,reason in [
            ('wrong.png',image_bytes(blank,'JPEG'),'attachment_format_mismatch'),
            ('broken.jpg',b'not an image','attachment_format_mismatch'),
            ('large.png',image_bytes(Image.new('L',(8193,1)),'PNG'),'image_size_invalid'),
            ('animated.gif',animated,'image_multiple_frames')]:
        items=[item(name,data)]
        files=metadata(items)
        with pytest.raises(AttachmentError,match=reason):
            extract('요약',items,files)
        assert files[0]['status']=='failed' and files[0]['reason_code']==reason
        assert 'text' not in files[0]


def test_blank_image_holds_whole_request():
    require_ocr()
    from PIL import Image
    raw=image_bytes(Image.new('RGBA',(128,128),(0,0,0,0)),'PNG')
    items=[item('notice.txt',b'Example'),item('blank.png',raw)]
    files=metadata(items)
    with pytest.raises(AttachmentError,match='image_text_missing'):
        extract('요약',items,files)
    assert files[1]['reason_code']=='image_text_missing'


def test_ocr_rejects_missing_or_changed_weights(tmp_path,monkeypatch):
    import ocr_models
    monkeypatch.setattr(ocr_models, 'MODEL_DIR', tmp_path)
    monkeypatch.setattr(ocr_models, 'MODELS', [('test.onnx', 3, '0' * 64)])
    with pytest.raises(OSError):
        verified_models()
    (tmp_path/'test.onnx').write_bytes(b'abc')
    with pytest.raises(OSError):
        verified_models()


def test_select_reader_for_each_region():
    assert choose_text('신청 기한 2026', .94, '2026', .99) == '신청 기한 2026'
    assert choose_text('Bourse', .98, 'Bourse', .99) == 'Bourse'
    assert choose_text('0', .55, '奨学金', .99) == '奨学金'
    assert choose_text('Ultimo dia', .97, 'Último día', .99) == 'Último día'


def test_reading_order_keeps_columns_below_shared_heading():
    assert reading_order([
        (0,0,160,15,'Scholarships'),(90,40,160,50,'여름 학기'),
        (0,41,70,51,'봄 학기'),(0,56,70,66,'March'),(90,55,160,65,'June'),
    ]) == 'Scholarships\n\n봄 학기\nMarch\n\n여름 학기\nJune'


def test_wide_heading_above_two_adjacent_cards():
    assert reading_order([
        (0,0,170,12,'기간'), (0,18,60,28,'Spring'), (90,18,160,28,'Fall'),
        (0,30,60,40,'March'), (90,30,160,40,'September'),
    ]) == '기간\n\nSpring\nMarch\n\nFall\nSeptember'
