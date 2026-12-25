"""Local RapidOCR model files, in detector, Korean and multilingual order."""
import hashlib
from pathlib import Path
import sys

MODEL_DIR = Path(sys.prefix) / 'share' / 'n2sf-ocr'
# Pinned against RapidAI/RapidOCR python/rapidocr/default_models.yaml.
MODELS = (
    ('PP-OCRv6/det/PP-OCRv6_det_small.onnx', 9929594,
     '090f04abcd9d9a7498bc4ebf677e4cb9bdce1fe4197ddb7e529f1ef44e1ff94f'),
    ('PP-OCRv5/rec/korean_PP-OCRv5_rec_mobile.onnx', 13488748,
     'cd6e2ea50f6943ca7271eb8c56a877a5a90720b7047fe9c41a2e541a25773c9b'),
    ('PP-OCRv6/rec/PP-OCRv6_rec_small.onnx', 21234383,
     '6f327246b50388f3c176ae304bd95767ea6dc0c9ae92153ef8cbe210b3c14884'),
)


def model_matches(path, size, digest):
    if not path.is_file() or path.stat().st_size != size:
        return False
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest() == digest


def verified_models():
    paths = []
    for source, size, digest in MODELS:
        path = MODEL_DIR / Path(source).name
        if not model_matches(path, size, digest):
            raise OSError(f'문자 인식 모델을 확인할 수 없습니다. {path.name}')
        paths.append(path)
    return tuple(paths)
