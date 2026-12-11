#!/usr/bin/env python3
"""Rebuild or check the release files: the SHA-256 manifest, AGNTX_AGENT_RUNTIME.zip and its .sha256.

The release inventory is the file list already in PUBLIC_FILE_SHA256_MANIFEST.json.
To add or remove a release file, add or remove its entry there, then rebuild.

    python -B tools/build_release.py           # rewrite the manifest, the ZIP and the .sha256
    python -B tools/build_release.py --check   # write nothing; exit 1 if any of them is stale
"""
import argparse
import hashlib
import io
import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from INSTALL import mapped_bytes, mapped_path, read_archive  # noqa: E402  (same mapping the installer applies)

MANIFEST = 'PUBLIC_FILE_SHA256_MANIFEST.json'
ARCHIVE = 'AGNTX_AGENT_RUNTIME.zip'
CHECKSUM = 'AGNTX_AGENT_RUNTIME.sha256'
FIXED_TIME = (1980, 1, 1, 0, 0, 0)  # same bytes in, same ZIP out


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build_manifest(root):
    """Return the manifest bytes computed from the tree, and the release files' bytes."""
    current = json.loads((root / MANIFEST).read_text(encoding='utf8'))
    files = {name: (root / name).read_bytes() for name in current['files']}
    manifest = {
        'algorithm': 'sha256',
        'release': json.loads((root / 'RELEASE.json').read_text(encoding='utf8'))['release'],
        'files': {name: sha(raw) for name, raw in files.items()},
        # A global install rewrites some files (see INSTALL.mapped_bytes), so hash the rewritten bytes.
        'global_files': {mapped_path(name, 'global'): sha(mapped_bytes(name, raw, 'global'))
                         for name, raw in files.items()},
    }
    text = json.dumps(manifest, ensure_ascii=False, indent=2) + '\n'
    return text.replace('\n', '\r\n').encode('utf8'), files  # the manifest has always used CRLF


def build_archive(files, manifest):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w') as archive:
        for name, raw in sorted({**files, MANIFEST: manifest}.items()):
            info = zipfile.ZipInfo(name, FIXED_TIME)
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(info, raw)
    return buffer.getvalue()


def stale_files(root, manifest):
    stale = []
    if (root / MANIFEST).read_bytes() != manifest:
        stale.append(MANIFEST)
    try:
        # read_archive checks that the ZIP holds exactly the manifest's files with matching hashes.
        packed, _, digest = read_archive(root / ARCHIVE)
        if packed[MANIFEST] != manifest:
            stale.append(ARCHIVE)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as error:
        return stale + [f'{ARCHIVE} ({error})', CHECKSUM]
    checksum = root / CHECKSUM
    recorded = checksum.read_text(encoding='utf8').split() if checksum.is_file() else []
    if not recorded or recorded[0] != digest:
        stale.append(CHECKSUM)
    return stale


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--check', action='store_true', help='write nothing; exit 1 if a release file is stale')
    args = parser.parse_args(argv)
    manifest, files = build_manifest(ROOT)
    if args.check:
        stale = stale_files(ROOT, manifest)
        for name in stale:
            print('stale: ' + name)
        if stale:
            print('run: python -B tools/build_release.py')
        return 1 if stale else 0
    archive = build_archive(files, manifest)
    (ROOT / MANIFEST).write_bytes(manifest)
    (ROOT / ARCHIVE).write_bytes(archive)
    (ROOT / CHECKSUM).write_text(f'{sha(archive)}  {ARCHIVE}\n', encoding='utf8', newline='\n')
    read_archive(ROOT / ARCHIVE)  # the installer must accept what was just built
    print(f'{len(files)} files, {ARCHIVE} sha256 {sha(archive)}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
