"""Audit a RhineSign --check-signing-repack artifact, not trust or installability.

Usage: python scripts/check_offline_roundtrip.py original.ipa repacked.ipa --mode keep
Only aggregate counts or fixed error codes are printed. Neither ZIP is extracted.
"""
import argparse
import hashlib
import json
import plistlib
import re
import stat
import zipfile

MAPPED = frozenset('*?<>|"')
ALIASES = frozenset(chr(0xF000 + ord(c)) for c in MAPPED)
SEAL = '_CodeSignature/CodeResources'


class AuditError(Exception):
    pass


def require(ok, code):
    if not ok:
        raise AuditError(code)


def inventory(archive):
    files, seen = set(), set()
    total = 0
    for item in archive.infolist():
        name = item.filename.removesuffix('/')
        require(name == item.orig_filename.removesuffix('/') and
                not ALIASES.intersection(name) and '\\' not in name and
                all(p not in ('', '.', '..') for p in name.split('/')) and
                not stat.S_ISLNK(item.external_attr >> 16), 'invalid_path')
        require(name.lower() not in seen, 'duplicate_path')
        seen.add(name.lower())
        if not item.is_dir():
            total += item.file_size
            require(total <= 128 * 1024**3, 'oversized_archive')
            files.add(name)
    return files


def read_plist(archive, path):
    require(archive.getinfo(path).file_size <= 32 * 1024**2, 'oversized_plist')
    result = plistlib.loads(archive.read(path))
    require(isinstance(result, dict), 'invalid_plist')
    return result


def digest(archive, path):
    # Reading to EOF checks the ZIP CRC as well as computing a content digest.
    with archive.open(path) as stream:
        return hashlib.file_digest(stream, 'sha256').digest()


def expected_info(old, app_id, rewrite):
    expected = dict(old)
    if rewrite:
        old_id = old.get('CFBundleIdentifier')
        require(isinstance(old_id, str) and
                (old_id == app_id if rewrite == 'app' else old_id.startswith(app_id + '.')),
                'invalid_original_identifier')
        new_id = app_id + '.OFFLINETEST' + old_id[len(app_id):]
        expected['CFBundleIdentifier'] = new_id
        # isideload also rewrites references to this bundle in BG task IDs.
        key = 'BGTaskSchedulerPermittedIdentifiers'
        if isinstance(old.get(key), list):
            expected[key] = [v.replace(old_id, new_id) if isinstance(v, str) else v
                             for v in old[key]]
    return expected


def audit(original, candidate, mode):
    require(mode in ('keep', 'omit'), 'invalid_mode')
    source, output = inventory(original), inventory(candidate)
    mains = [n[:-len('Info.plist')] for n in source
             if re.fullmatch(r'Payload/[^/]+\.app/Info\.plist', n)]
    require(len(mains) == 1, 'main_bundle_count')
    main = mains[0]
    app_id = read_plist(original, main + 'Info.plist').get('CFBundleIdentifier')
    require(isinstance(app_id, str) and app_id, 'missing_main_identifier')
    extensions = {m[0] for n in source
                  if (m := re.match(re.escape(main) + r'PlugIns/[^/]+\.appex/', n))}
    require(all(p + 'Info.plist' in source for p in extensions), 'incomplete_extension')
    excluded = tuple(extensions) if mode == 'omit' else ()
    selected = {n for n in source if not n.startswith(excluded)}
    bundles = {n[:-len('Info.plist')] for n in selected if n.startswith(main) and
               n.endswith(('.app/Info.plist', '.framework/Info.plist', '.appex/Info.plist'))}
    seals = {p + SEAL for p in bundles}
    # Only the immediate store signature directory of a code bundle is obsolete.
    obsolete = tuple(p + 'SC_Info/' for p in bundles)
    required = {n for n in selected if not n.startswith(obsolete)} | seals
    require(output == required, 'unexpected_or_missing_entries')
    executables = {}
    for prefix in bundles:
        path = prefix + 'Info.plist'
        old = read_plist(original, path)
        rewrite = 'app' if prefix == main else 'extension' if prefix in extensions else None
        require(read_plist(candidate, path) == expected_info(old, app_id, rewrite),
                'unexpected_bundle_metadata')
        exe = old.get('CFBundleExecutable')
        require(isinstance(exe, str) and exe and '/' not in exe and prefix + exe in output,
                'missing_bundle_executable')
        executables[prefix] = exe

    libraries = {n for n in selected if n.startswith(main) and n.endswith('.dylib')}
    code = libraries | {k + v for k, v in executables.items()}
    metadata = {p + 'Info.plist' for p in bundles}
    comparable = required - code - seals - metadata
    restored = {n for n in comparable if MAPPED.intersection(n)}
    hashes = {n: digest(candidate, n) for n in output}
    for name in comparable:
        require(digest(original, name) == hashes[name], 'resource_changed')

    # This pinned signer merges nested hashes into every parent seal. Recheck
    # every files2 entry against the packed bytes, including nested code and
    # seals, without assuming re-signed executables match their original bytes.
    checked = 0
    mapped_in_seals = set()
    for prefix, exe in executables.items():
        seal = read_plist(candidate, prefix + SEAL)
        table = seal.get('files2')
        require(isinstance(table, dict), 'missing_files2')
        expected = {n[len(prefix):] for n in output if n.startswith(prefix)}
        expected.difference_update({exe, SEAL, 'Info.plist', 'PkgInfo', '.DS_Store'})
        expected = {n for n in expected if not n.endswith(('/.DS_Store', '.lproj/locversion.plist'))}
        require(expected == table.keys(), 'seal_coverage_mismatch')
        for key, entry in table.items():
            name = prefix + key
            require(isinstance(entry, dict) and entry.get('hash2') == hashes[name],
                    'seal_hash2_mismatch')
            if name in restored:
                mapped_in_seals.add(name)
            checked += 1
    require(restored == mapped_in_seals, 'mapped_resource_not_sealed')
    return dict(ok=True, mode=mode, files=len(output), resources=len(comparable),
                extensions=len(extensions) - len(excluded), omitted=len(excluded),
                dylibs=len(libraries), frameworks=sum(p.endswith('.framework/') for p in bundles),
                mapped=len(restored), seals=len(seals), hash2=checked)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('original')
    parser.add_argument('candidate')
    parser.add_argument('--mode', choices=('keep', 'omit'), required=True)
    args = parser.parse_args()
    try:
        with zipfile.ZipFile(args.original) as a, zipfile.ZipFile(args.candidate) as b:
            print(json.dumps(audit(a, b, args.mode), separators=(',', ':')))
        return 0
    except AuditError as exc:
        reason = str(exc)
    except Exception:
        # ZIP/plist/OS errors can contain paths or application data.
        reason = 'input_or_format_error'
    print(json.dumps({'ok': False, 'error': reason}, separators=(',', ':')))
    return 1


if __name__ == '__main__':
    raise SystemExit(main())
