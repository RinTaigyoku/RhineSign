"""Synthetic, credential-free desktop extension regression matrix (Python 3.11+).

python -B scripts/test_extension_matrix.py --engine engine/target/release/rhinesign-engine.exe --output NEW_FOLDER

Only the offline signing/repack command is run. No input IPA, certificate,
personal provisioning profile, network or phone is needed. The default tiny
Mach-O only represents a file structure, not a program. Optionally pass
--macho OWN_THIN_ARM64_TEST_EXECUTABLE to exercise a locally compiled fixture.
Passing this audit does not establish Apple trust, capabilities or installability.
"""
import argparse
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import plistlib
import struct
import subprocess
import sys
import zipfile

if __package__:
    from .check_offline_roundtrip import AuditError, audit, require
else:
    from check_offline_roundtrip import AuditError, audit, require


@dataclass(frozen=True)
class Case:
    slug: str
    app_name: str
    identifier: str
    count: int
    libraries: bool = False
    unicode: bool = False
    binary_plist: bool = False
    mapped: bool = False
    extension_libraries: bool = False


CASES = (
    Case('plain', 'Calendar', 'org.example.calendar', 0),
    Case('libraries', 'Notes', 'io.example.Writer', 0, libraries=True, binary_plist=True),
    Case('widget', 'TransitBoard', 'test.city.transit-board', 1),
    Case('share', '图册', 'example.media.Gallery', 1, unicode=True, binary_plist=True),
    Case('suite', 'Daily Report', 'org.example.reader-v2', 3, libraries=True, mapped=True),
    Case('locales', '画册 与笔记', 'io.paper.Exhibit', 5, libraries=True, unicode=True,
         binary_plist=True, mapped=True),
    Case('extension-kit', 'Timers', 'io.example.timers', 2, libraries=True,
         extension_libraries=True),
    Case('many', 'Organizer', 'net.example.organizer', 11, binary_plist=True),
)
POINTS = (
    ('Widget', 'com.apple.widgetkit-extension'),
    ('Share', 'com.apple.share-services'),
    ('Service', 'com.apple.usernotifications.service'),
    ('Content', 'com.apple.usernotifications.content-extension'),
    ('Action', 'com.apple.ui-services'),
)


def synthetic_macho(*, library=False):
    """Companion to the 512-byte fixture in engine/src/tests.rs. No program entry point."""
    data = bytearray(512)
    struct.pack_into('<8I', data, 0, 0xfeedfacf, 0x100000c, 0, 6 if library else 2, 3, 160, 0, 0)
    for offset, name, vm, pos, length, flags in (
        (32, b'__TEXT', 0x100000000, 0, 512, 5), (104, b'__LINKEDIT', 0x100004000, 512, 0, 1)
    ):
        struct.pack_into('<II16sQQQQIIII', data, offset, 25, 72, name, vm, 16384,
                         pos, length, 7, flags, 0, 0)
    struct.pack_into('<4I', data, 176, 0x1d, 16, 512, 0)
    return bytes(data)


def build(path, case, executable):
    root = f'Payload/{case.app_name}.app/'
    plist_fmt = plistlib.FMT_BINARY if case.binary_plist else plistlib.FMT_XML
    with zipfile.ZipFile(path, 'x', compression=zipfile.ZIP_DEFLATED) as z:
        def write_bundle(folder, bundle_id, name, package, point=None):
            info = dict(CFBundleExecutable=name, CFBundleName=name,
                        CFBundleIdentifier=bundle_id, CFBundlePackageType=package,
                        CFBundleVersion='42', CFBundleShortVersionString='1.2.3')
            if package != 'FMWK':
                info['BGTaskSchedulerPermittedIdentifiers'] = [bundle_id + '.task', 'test.external']
            if point:
                info['NSExtension'] = {'NSExtensionPointIdentifier': point}
            content = synthetic_macho(library=True) if package == 'FMWK' else executable
            z.writestr(folder + 'Info.plist', plistlib.dumps(info, fmt=plist_fmt))
            z.writestr(folder + name, content)
            resource = '资料/问答.txt' if case.unicode else 'Assets/item.txt'
            if case.mapped:
                resource += '*?.dat'
            z.writestr(folder + resource, ('TEST ' + bundle_id).encode())

        def libraries(folder, name):
            lib = folder + 'Frameworks/'
            z.writestr(lib + name + '.dylib', synthetic_macho(library=True))
            write_bundle(lib + name + '.framework/', 'org.example.' + name, name, 'FMWK')

        write_bundle(root, case.identifier, '主程序' if case.unicode else 'Main', 'APPL')
        z.writestr(root + 'en.lproj/Localizable.strings', b'"TEST" = "TEST";')
        if case.libraries:
            libraries(root, 'Rendering')
        for index in range(case.count):
            typename, point = POINTS[(index + int(case.slug == 'share')) % len(POINTS)]
            name = f'扩展 {typename}{index}' if case.unicode else f'{typename}{index}'
            folder = root + 'PlugIns/' + name + '.appex/'
            identifier = f'{case.identifier}.extensions.{typename}{index}'
            write_bundle(folder, identifier, name, 'XPC!', point)
            if index == 0 and case.extension_libraries:
                libraries(folder, 'Formatting')


def run_case(engine, root, case, mode, original, expected_hash):
    folder = root / f'{case.slug}-{mode}'
    env = {k: v for k, v in os.environ.items()
           if k.upper() in ('SYSTEMROOT', 'WINDIR', 'PATH', 'SYSTEMDRIVE')}
    env.update(TEMP=str(root), TMP=str(root), TMPDIR=str(root))
    command = [str(engine), '--check-signing-repack', str(original), str(folder),
               f'--{mode}-extensions']
    result = subprocess.run(command, cwd=root, env=env, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=90, check=False)
    require(result.returncode == 0, 'offline_engine_failed')
    events = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    messages = [e for e in events if e['type'] not in ('stage', 'progress')]
    require([e['type'] for e in messages] == ['inspection', 'structure', 'done'],
            'unexpected_offline_protocol')
    inspection, structure, done = (e['data'] for e in messages)
    omitted = case.count if mode == 'omit' else 0
    kept = case.count - omitted
    kits = int(case.libraries) + int(case.extension_libraries and mode == 'keep')
    all_kits = int(case.libraries) + int(case.extension_libraries)
    require(inspection == dict(extensions=case.count, omitted=omitted, frameworks=all_kits,
                               dylibs=all_kits, mapped=(1 + case.count + all_kits) * case.mapped),
            'unexpected_inventory')
    require(structure.get('apple_authorized') is False and structure.get('bundles') == 1 + kept
            and structure.get('slices') == 1 + kept + 2 * kits, 'wrong_structural_counts')
    require(done.get('offline_repack_verified') is True, 'missing_offline_verification')
    with original.open('rb') as handle:
        require(hashlib.file_digest(handle, 'sha256').digest() == expected_hash, 'source_changed')
    with zipfile.ZipFile(original) as source, zipfile.ZipFile(folder / 'repacked.ipa') as output:
        report = audit(source, output, mode)
    require(report['extensions'] == kept and report['omitted'] == omitted
            and report['frameworks'] == kits and report['dylibs'] == kits
            and report['mapped'] == (1 + kept + kits) * case.mapped,
            'unexpected_output_counts')
    return dict(case=case.slug, slices=structure['slices'], **report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--engine', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True, help='New directory; never overwritten')
    parser.add_argument('--macho', type=Path, help='Optional locally compiled arm64 test executable')
    args = parser.parse_args()
    engine = args.engine.resolve(strict=True)
    root = args.output.resolve()
    if not engine.is_file() or root.exists():
        parser.error('Select an existing engine and a new output directory')
    binary = args.macho.read_bytes() if args.macho else synthetic_macho()
    if (len(binary) < 32 or binary[:8] != struct.pack('<II', 0xfeedfacf, 0x100000c)
            or struct.unpack_from('<I', binary, 12)[0] != 2):
        parser.error('Expected a thin arm64 Mach-O test executable')
    root.mkdir(parents=True, exist_ok=False)
    results = []
    for case in CASES:
        source = root / f'{case.slug}.ipa'
        build(source, case, binary)
        with source.open('rb') as handle:
            expected_hash = hashlib.file_digest(handle, 'sha256').digest()
        for mode in ('keep', 'omit'):
            try:
                item = run_case(engine, root, case, mode, source, expected_hash)
            except (AuditError, OSError, ValueError, KeyError, zipfile.BadZipFile,
                    subprocess.TimeoutExpired) as exc:
                reason = str(exc) if isinstance(exc, AuditError) else type(exc).__name__
                item = dict(case=case.slug, mode=mode, ok=False, error=reason)
            print(json.dumps(item, separators=(',', ':')))
            results.append(item)
    failures = sum(not row['ok'] for row in results)
    summary = dict(cases=len(CASES), runs=len(results), passed=len(results) - failures,
                   failed=failures, apple_authorized=False, device_tested=False,
                   executable='compiled-fixture' if args.macho else 'synthetic-header')
    (root / 'summary.json').write_text(json.dumps({**summary, 'results': results}, indent=2)
                                      + '\n', encoding='utf8')
    print(json.dumps(summary, separators=(',', ':')))
    return int(bool(failures))


if __name__ == '__main__':
    sys.exit(main())
