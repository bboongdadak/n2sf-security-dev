"""Local text-only transfer. Never hand the provider a binary or an upload URL."""
import base64
import hashlib
import io
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from functools import lru_cache
from pathlib import Path

MAX_FILES = 5
MAX_BYTES = 12 * 1024 * 1024
MAX_CHARS = 8192
MAX_SECONDS = 180
AUDIO = {'mp3':'mp3', 'wav':'wav', 'ogg':'ogg', 'flac':'flac', 'm4a':'mov', 'aac':'aac'}
VIDEO = {'mp4':'mov', 'mov':'mov', 'mkv':'matroska', 'webm':'matroska'}
IMAGE = {'png':'PNG', 'jpg':'JPEG', 'jpeg':'JPEG', 'webp':'WEBP', 'bmp':'BMP', 'gif':'GIF'}
OFFICE = {'docx':'word/', 'pptx':'ppt/', 'xlsx':'xl/', 'hwpx':'Contents/'}
LEGACY = {'doc', 'xls', 'ppt', 'hwp'}


class AttachmentError(Exception):
    """Only fixed reason codes may cross the preflight boundary."""


def metadata(items):
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_FILES:
        raise ValueError('invalid_attachments')
    files, names = [], set()
    for item in items:
        if not isinstance(item, dict) or set(item) != {'path', 'data'}:
            raise ValueError('invalid_attachment')
        path = item['path']
        if (not isinstance(path, str) or not 1 <= len(path) <= 512 or not path.isprintable()
                or '\\' in path or ':' in path or any(p in ('', '.', '..') for p in path.split('/'))
                or path in names or not isinstance(item['data'], str)):
            raise ValueError('invalid_attachment')
        names.add(path)
        suffix = Path(path).suffix.lower().lstrip('.')
        kind = ('image' if suffix in IMAGE else 'audio' if suffix in AUDIO
                else 'video' if suffix in VIDEO else 'document')
        files.append({'path': path, 'kind': kind, 'status': 'pending', 'format': suffix})
    return files


def _run(command, folder, limit, *, probe=False, errors=None):
    # Child filenames are generated locally, never taken from a supplied path.
    with tempfile.TemporaryFile(dir=folder) as output:
        try:
            result = subprocess.run(
                ['prlimit', '--cpu=20', '--as=1610612736', f'--fsize={limit}', '--', *command],
                cwd=folder, stdin=subprocess.DEVNULL, timeout=30,
                stdout=subprocess.DEVNULL if probe else output, stderr=output if probe else subprocess.DEVNULL,
                env={'PATH':'/usr/bin:/bin', 'LC_ALL':'C.UTF-8'})
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise AttachmentError('attachment_tool_unavailable') from exc
        if output.tell() >= limit:
            raise AttachmentError('attachment_too_long')
        if result.returncode:
            raise AttachmentError((errors or {}).get(result.returncode, 'attachment_parse_failed'))
        output.seek(0)
        return output.read()


def _image(source, suffix):
    folder = source.parent
    # Decode the upload and run both readers in one resource-limited child.
    worker = Path(__file__).resolve().with_name('prepare_image.py')
    errors = {10:'attachment_format_mismatch', 11:'image_size_invalid', 12:'image_multiple_frames',
              13:'ocr_unavailable', 14:'image_text_missing'}
    text = _run([sys.executable, '-I', '-B', str(worker), source.name, IMAGE[suffix]],
                folder, 512 * 1024, errors=errors).decode('utf-8').strip()
    if not any(c.isalnum() for c in text):
        raise AttachmentError('image_text_missing')
    return text


def _document(source, suffix, raw):
    if suffix in ('txt', 'csv', 'md'):
        if b'\0' in raw:
            raise AttachmentError('attachment_format_mismatch')
        try:
            return raw.decode('utf-8-sig')
        except UnicodeError:
            return raw.decode('cp949')
    if suffix in OFFICE:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            members = archive.infolist()
            if (len(members) > 3000 or sum(i.file_size for i in members) > 64 * 1024**2
                    or any(i.flag_bits & 1 for i in members)
                    or not any(i.filename.startswith(OFFICE[suffix]) for i in members)):
                raise AttachmentError('attachment_invalid_container')
            if suffix == 'hwpx':
                sections = sum(1 for i in members if re.fullmatch(r'Contents/section[0-9]+\.xml', i.filename))
    elif suffix in LEGACY:
        if not raw.startswith(b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1') and not (
                suffix == 'hwp' and raw.startswith(b'HWP Document File')):
            raise AttachmentError('attachment_format_mismatch')
    elif suffix == 'pdf':
        if not raw.startswith(b'%PDF-'):
            raise AttachmentError('attachment_format_mismatch')
    else:
        raise AttachmentError('attachment_unsupported')
    tool = Path(sys.executable).with_name('jdoc')
    executable = str(tool) if tool.is_file() else shutil.which('jdoc')
    if not executable:
        raise AttachmentError('jdoc_unavailable')
    text = _run([executable, source.name, '--format', 'text'], source.parent, 512 * 1024).decode('utf-8')
    if suffix == 'hwpx':
        # JDoc starts each HWPX section with its own page-one header. Keep ambiguous body text.
        header = '--- Page 1 ---\n\n'
        if sections > 1:
            cleaned, count = re.subn(r'(?<=\n\n\n)' + re.escape(header), '', text)
            if count == sections - 1:
                text = cleaned
        text = text.removeprefix(header)
    return text


@lru_cache(maxsize=1)
def _model():
    from faster_whisper import WhisperModel
    return WhisperModel('small', device='cpu', compute_type='int8', cpu_threads=4,
                        local_files_only=True)


def _media(source, file):
    from imageio_ffmpeg import get_ffmpeg_exe
    suffix = file['format']
    args = [shutil.which('ffmpeg') or get_ffmpeg_exe(), '-hide_banner', '-nostdin',
            '-protocol_whitelist', 'file', '-f', (AUDIO | VIDEO)[suffix], '-i', source.name]
    probe = _run([*args, '-t', '0', '-f', 'null', '-'], source.parent, 65536, probe=True).decode('utf8', 'replace')
    streams = re.findall(r'^\s*Stream #0:\d+[^:\r\n]*:\s+(Audio|Video|Subtitle):', probe.split('Stream mapping:')[0], re.M)
    if streams.count('Audio') > 1 or streams.count('Subtitle') > 1:
        raise AttachmentError('attachment_multiple_tracks')
    if 'Video' in streams:
        file['kind'] = 'video'
    parts = []
    if 'Audio' in streams:
        pcm = _run([*args, '-xerror', '-map', '0:a:0', '-ac', '1', '-ar', '16000', '-threads', '1',
                    '-t', str(MAX_SECONDS + 1), '-f', 's16le', '-'], source.parent, MAX_SECONDS * 32000 + 1)
        if not pcm or len(pcm) > MAX_SECONDS * 32000:
            raise AttachmentError('attachment_audio_invalid')
        import numpy as np
        audio = np.frombuffer(pcm, dtype='<i2').astype('float32') / 32768
        try:
            segments, info = _model().transcribe(audio, language=None, task='transcribe',
                                                 beam_size=3, vad_filter=True)
            transcript = ' '.join(s.text.strip() for s in segments).strip()
        except Exception as exc:
            raise AttachmentError('transcription_unavailable') from exc
        if not transcript:
            raise AttachmentError('attachment_speech_missing')
        file.update(language=info.language, duration_seconds=round(len(pcm) / 32000, 2))
        parts.append(transcript)
    if 'Subtitle' in streams:
        subtitles = _run([*args, '-map', '0:s:0', '-f', 'srt', '-'], source.parent, 512 * 1024).decode('utf-8')
        parts.append(subtitles)
    file['subtitles'] = 'Subtitle' in streams
    return '\n'.join(parts)


def extracted_parts(files):
    """Use the same names and line endings for review and for the approved text."""
    return tuple((file['path'], file['text'].replace('\r\n','\n').replace('\r','\n').rstrip('\n'))
                 for file in files)


def extract(prompt, items, files):
    """Extract into an audit snapshot and form exactly one text input for both checks."""
    total = 0
    for item, file in zip(items, files, strict=True):
        try:
            raw = base64.b64decode(item['data'], validate=True)
            total += len(raw)
            file.update(size=len(raw), sha256=hashlib.sha256(raw).hexdigest())
            if total > MAX_BYTES or not raw:
                raise AttachmentError('attachment_size_invalid')
            with tempfile.TemporaryDirectory(prefix='n2sf-') as folder:
                suffix = file['format']
                if not re.fullmatch('[a-z0-9]{1,8}', suffix):
                    raise AttachmentError('attachment_unsupported')
                source = Path(folder) / ('input.' + suffix)
                source.write_bytes(raw)
                if file['kind'] == 'image':
                    text = _image(source, suffix)
                elif file['kind'] == 'document':
                    text = _document(source, suffix, raw)
                else:
                    text = _media(source, file)
            if not text.strip() or '\0' in text:
                raise AttachmentError('attachment_empty')
            file.update(status='extracted', text=text)
        except AttachmentError as exc:
            file.update(status='failed', reason_code=str(exc))
            raise
        except Exception as exc:
            file.update(status='failed', reason_code='attachment_parse_failed')
            raise AttachmentError('attachment_parse_failed') from exc
    combined = prompt + ''.join(f'\n\n[첨부 {path}]\n{text}' for path, text in extracted_parts(files))
    if len(combined) > MAX_CHARS:
        raise AttachmentError('attachment_too_long')
    return combined
