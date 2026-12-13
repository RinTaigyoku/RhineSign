"""Build the Windows desktop GUI distribution with source and third-party license texts."""
from pathlib import Path
import argparse
import importlib.metadata
import shutil
import subprocess
import sys
import zipfile

r = Path(__file__).resolve().parents[1]

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--build-root', type=Path, default=r, help='Parent of dist and build')
parser.add_argument('--engine-target', type=Path, default=r / 'engine/target')
args = parser.parse_args()
base = args.build_root.resolve()
engine = args.engine_target.resolve()

out = base / 'dist/RhineSign'
if out.exists():
    raise SystemExit('Choose a fresh --build-root. Never overwrite a potentially used self-signing folder.')
if not (engine / 'license-report/dependency-inventory.json').is_file():
    raise SystemExit('Missing engine license report')

subprocess.run([
    sys.executable, '-m', 'PyInstaller', '--onedir', '--noconsole', '--name', 'RhineSign',
    '--specpath', str(base / 'build/spec'), '--workpath', str(base / 'build/pyinstaller'),
    '--distpath', str(base / 'dist'), '--icon', str(r / 'assets/icon.ico'),
    '--add-data', str(r / 'assets') + ';assets',
    '--add-binary', str(engine / 'release/rhinesign-engine.exe') + ';engine',
    str(r / 'app.py'),
], cwd=r, check=True)

for name in ('README.md', 'LICENSE', 'THIRD_PARTY_NOTICES.txt'):
    shutil.copyfile(r / name, out / name)
shutil.copytree(r / 'docs/screenshots', out / 'docs/screenshots', dirs_exist_ok=True)
if (r / 'docs/release-2.0.md').is_file():
    shutil.copyfile(r / 'docs/release-2.0.md', out / 'docs/release-2.0.md')
for f in (engine / 'license-report').glob('*'):
    shutil.copyfile(f, out / f.name)

dep = r / 'engine/generated-deps/apple-codesign-quick'
assert (dep / 'RHINESIGN_PATCH.json').is_file()
for name in ('COPYING', 'COPYING.LESSER'):
    shutil.copyfile(r / 'licenses' / name, out / name)

files = (
    list(r.glob('*.py'))
    + list(r.glob('*.md'))
    + [r / 'LICENSE', r / 'THIRD_PARTY_NOTICES.txt', r / 'QT-SOURCE.txt',
       r / 'engine/Cargo.toml', r / 'engine/Cargo.lock', r / 'engine/collect_licenses.py']
)
for folder in ('engine/src', 'scripts', 'tests', 'assets', 'licenses', '.github/workflows', 'docs/screenshots'):
    if (r / folder).exists():
        files += list((r / folder).rglob('*'))
files += list(dep.rglob('*'))
if (r / 'docs/release-2.0.md').is_file():
    files.append(r / 'docs/release-2.0.md')

with zipfile.ZipFile(out / 'CorrespondingSource.zip', 'w', zipfile.ZIP_DEFLATED) as z:
    for f in sorted(set(files)):
        if not f.is_file() or '__pycache__' in f.parts:
            continue
        assert f.suffix not in ('.ipa', '.p12', '.dpapi', '.exe', '.pyc')
        z.write(f, f.relative_to(r))
print('Desktop, licenses and corresponding source packaged.')

# Preserve all license texts shipped by the unmodified Qt Python wheels.
for distribution in ('PySide6-Essentials', 'shiboken6'):
    dist = importlib.metadata.distribution(distribution)
    for item in dist.files or []:
        if any(k in str(item).lower() for k in ('license', 'copying', 'notice')):
            source = Path(dist.locate_file(item))
            if source.is_file():
                target = out / 'Qt-Licenses' / distribution / str(item).replace('..', '_')
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)
shutil.copyfile(r / 'QT-SOURCE.txt', out / 'QT-SOURCE.txt')
shutil.copytree(r / 'licenses', out / 'licenses', dirs_exist_ok=True)
