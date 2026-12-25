"""Local, resource-limited recognition of uploaded images."""
import os
from pathlib import Path
import re
from statistics import median
import sys


def choose_text(korean, k_score, multilingual, m_score):
    # The multilingual reader can be very confident about the digits it kept while dropping Hangul.
    korean, multilingual = korean.strip(), multilingual.strip()
    hangul = re.search('[가-힣]', korean)
    if multilingual and not hangul and m_score >= max(0.85, k_score - 0.03):
        return multilingual
    if not multilingual or k_score > m_score:
        return korean
    if hangul and k_score >= 0.8 and (
            k_score + 0.08 >= m_score or len(korean) > 2 * len(multilingual)):
        return korean
    return multilingual


def reading_order(lines):
    """Use the whitespace between sections and columns before sorting individual rows."""
    if not lines:
        return ''
    height = median(max(1, bottom - top) for _, top, _, bottom, _ in lines)

    def groups(items, axis, gap):
        blocks = []
        end = -float('inf')
        for item in sorted(items, key=lambda item: item[axis]):
            if item[axis] - end > gap:
                blocks.append([])
            blocks[-1].append(item)
            end = max(end, item[axis + 2])
        return blocks

    def by_row(items):
        rows = []
        for item in sorted(items, key=lambda v: v[1] + v[3]):
            center = (item[1] + item[3]) / 2
            if not rows or center - start > height / 2:
                start = center
                rows.append([])
            rows[-1].append(item)
        return rows

    def render(rows):
        return '\n'.join('  '.join(v[4] for v in sorted(row)) for row in rows)

    result = []
    for section in groups(lines, 1, height * 1.3):
        # Keep the heading above a row of cards from joining otherwise separate columns.
        rows = by_row(section)
        if len(rows) >= 3 and len(rows[-2]) == len(rows[-1]) > 1 and len(rows[-3]) < len(rows[-2]):
            result.append(render(rows[:-2]))
            section = rows[-2] + rows[-1]
        for column in groups(section, 0, height * 1.3):
            result.append(render(by_row(column)))
    return '\n\n'.join(result)


def recognize(image):
    import cv2
    from rapidocr import LangRec, ModelType, OCRVersion, RapidOCR
    from rapidocr.main import RapidOCRError
    from ocr_models import verified_models

    detector, korean, multilingual = verified_models()
    cv2.setNumThreads(1)
    params = {
        'Global.use_cls': False, 'Global.log_level': 'error',
        'Global.max_side_len': 3300, 'Det.limit_side_len': 1536, 'Det.limit_type': 'max',
        'Det.model_path': str(detector), 'Rec.model_path': str(multilingual),
        'EngineConfig.onnxruntime.intra_op_num_threads': 2,
        'EngineConfig.onnxruntime.inter_op_num_threads': 1,
    }
    multi = RapidOCR(params=params)
    ko = RapidOCR(params={**params, 'Rec.model_path': str(korean),
                          'Rec.lang_type': LangRec.KOREAN, 'Rec.model_type': ModelType.MOBILE,
                          'Rec.ocr_version': OCRVersion.PPOCRV5})
    pixels, record = multi.preprocess_img(multi.load_img(image))
    try:
        regions, detection = multi.detect_and_crop(pixels, record)
    except RapidOCRError:
        return ''
    first = ko.recognize_txt(regions)
    second = multi.recognize_txt(regions)
    lines = []
    for box, crop, kr, ks, other, score in zip(detection.boxes, regions, first.txts, first.scores,
                                               second.txts, second.scores, strict=True):
        text = choose_text(kr, ks, other, score)
        # Retry unclear isolated marks and trailing consonants with more space around the crop.
        unclear = max(ks, score) < 0.5 and len(text) == 1
        mixed = re.search('[가-힣][ㄱ-ㅎㅏ-ㅣ]$', text) and re.fullmatch('[A-Za-z]', other.strip())
        if unclear or mixed:
            pad = max(8, round(crop.shape[0] * 0.15))
            expanded = cv2.copyMakeBorder(crop, pad, pad, pad, pad, cv2.BORDER_REPLICATE)
            retry = ko.recognize_txt([expanded])
            if unclear and retry.scores[0] >= 0.6 and retry.txts[0].strip():
                text = retry.txts[0]
            elif (mixed and retry.scores[0] >= 0.8 and
                  retry.txts[0].replace(' ', '') == text[:-1].replace(' ', '') + other.strip()):
                text = retry.txts[0]
        if text:
            lines.append((*box.min(axis=0).tolist(), *box.max(axis=0).tolist(), text))
    return reading_order(lines)


def prepare(source, expected):
    try:
        from PIL import Image, ImageOps, UnidentifiedImageError
    except ImportError:
        return 13

    try:
        with Image.open(source, formats=[expected]) as image:
            if image.width * image.height > 16_000_000 or max(image.size) > 8192:
                return 11
            if getattr(image, 'is_animated', False):
                return 12
            ImageOps.exif_transpose(image, in_place=True)
            if 'A' in image.getbands() or 'transparency' in image.info:
                rgba = image.convert('RGBA')
                rgb = Image.new('RGB', image.size, 'white')
                rgb.paste(rgba, mask=rgba.getchannel('A'))
            else:
                rgb = image.convert('RGB')
    except UnidentifiedImageError:
        return 10
    except Image.DecompressionBombError:
        return 11
    try:
        text = recognize(rgb)
    except (ImportError, OSError):
        return 13
    if not any(c.isalnum() for c in text):
        return 14
    sys.stdout.buffer.write(text.encode('utf-8'))
    return 0


if __name__ == '__main__':
    # -I excludes the source directory. Only load siblings from this script's directory.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    os.environ.update(OPENBLAS_NUM_THREADS='1', OMP_NUM_THREADS='1')
    sys.exit(prepare(sys.argv[1], sys.argv[2]))
