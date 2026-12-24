"""One-time Ubuntu installation into the configured Browser Mode environment."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

from faster_whisper.utils import download_model
from imageio_ffmpeg import get_ffmpeg_exe

JDOC_REVISION = '02b8b316c706ae7fdcdbde9bc5f5a738e0c5b375'


def install_jdoc():
    bindir = Path(sys.executable).parent
    dest = bindir / 'jdoc'
    if dest.is_file() and os.access(dest, os.X_OK):
        print('JDoc', dest)
        return
    for name in ('git', 'make', 'g++', 'prlimit'):
        if not shutil.which(name):
            sys.exit('Ubuntu에 git, build-essential, util-linux 패키지가 필요합니다.')
    env = {**os.environ, 'PATH':str(bindir) + os.pathsep + os.environ['PATH']}
    with TemporaryDirectory(prefix='n2sf-jdoc-') as folder:
        def run(*args):
            subprocess.run(args,cwd=folder,check=True,env=env)
        run('git','clone','--depth=1','--branch','v1.7.0','https://github.com/kiju7/JDoc.git','JDoc')
        actual = subprocess.check_output(['git','rev-parse','HEAD'],cwd=Path(folder)/'JDoc',text=True).strip()
        if actual != JDOC_REVISION:
            sys.exit('JDoc 버전을 확인할 수 없습니다.')
        flags = []
        if not Path('/usr/include/jpeglib.h').exists() and shutil.which('apt-get'):
            run('apt-get','download','libjpeg-turbo8-dev')
            package = next(Path(folder).glob('libjpeg-turbo8-dev*.deb'))
            run('dpkg-deb','-x',str(package),'jpeg')
            root = Path(folder)/'jpeg/usr'
            lib = next(root.glob('lib/*/libjpeg.a'))
            flags = [f'-DJPEG_INCLUDE_DIR={root}/include', f'-DJPEG_LIBRARY={lib}',
                     f'-DCMAKE_CXX_FLAGS=-I{root}/include/{lib.parent.name}']
        run('cmake','-S','JDoc','-B','build','-DCMAKE_BUILD_TYPE=Release',*flags)
        run('cmake','--build','build','--target','jdoc','-j','4')
        shutil.copy2(Path(folder)/'build/jdoc',dest)


if __name__ == '__main__':
    install_jdoc()
    print('FFmpeg',shutil.which('ffmpeg') or get_ffmpeg_exe())
    print('Whisper',download_model('small'))
    print('첨부 분석 도구 준비 완료')
