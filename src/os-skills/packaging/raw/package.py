#!/usr/bin/env python3
"""Build deterministic raw packages from the tracked OS Skills payload."""

import argparse
import datetime
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from release_catalog import check_payload, read_catalog, release_manifest


TABLE_START = re.compile(r"(?m)^[ \t]*\[")
ADAPTER_TABLE_HEADER = re.compile(r"\[\[adapters\]\][ \t]*(?:#.*)?")
ADAPTER_FRAMEWORK = re.compile(
    r'(?m)^[ \t]*framework[ \t]*=[ \t]*"(?P<framework>openclaw|hermes)"[ \t]*(?:#.*)?$'
)
OLD_ADAPTER = 'trust = "first-party"\ndest = "{datadir}/skills"'
NEW_ADAPTER = (
    'trust = "first-party"\nsource = ".anolisa"\n'
    'dest = "{datadir}/adapters/os-skills/{framework}"'
)


def _write_text_atomic(path: Path, text: str) -> None:
    """Write UTF-8 text atomically using a temp file in the target directory."""
    fd, temp_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent)
    )
    closed = False
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            closed = True
            handle.write(text)
        os.chmod(temp_name, 0o644)
        os.replace(temp_name, str(path))
    except BaseException:
        if not closed:
            os.close(fd)
        try:
            os.unlink(temp_name)
        except OSError:
            pass
        raise


def _validate_source_manifest(manifest: dict, version: str) -> None:
    component = manifest.get("component")
    if not isinstance(component, dict):
        raise ValueError("component.toml must define a [component] table")
    name = component.get("name")
    manifest_version = component.get("version")
    if (
        not isinstance(name, str)
        or not isinstance(manifest_version, str)
        or name != "os-skills"
        or manifest_version != version
    ):
        raise ValueError("component.toml identity does not match the requested release")


def _rewrite_raw_contract(source_contract: str, layout_text: str) -> str:
    """Normalize line endings and rewrite source contract into the raw contract."""
    normalized = source_contract.replace("\r\n", "\n")
    normalized_layout = layout_text.replace("\r\n", "\n")
    if (
        normalized.count('anolisa_min_version = "0.1.15"') != 1
        or normalized.count('modes = ["system"]') != 1
        or normalized.count(OLD_ADAPTER) != 2
    ):
        raise ValueError("component.toml raw contract source has changed")
    contract = normalized.replace(
        'anolisa_min_version = "0.1.15"', 'anolisa_min_version = "0.1.16"'
    )
    contract = contract.replace('modes = ["system"]', 'modes = ["user", "system"]')
    starts = [match.start() for match in TABLE_START.finditer(contract)]
    prefix = contract[: starts[0]] if starts else contract
    if OLD_ADAPTER in prefix:
        raise ValueError("component.toml raw contract source has changed")
    pieces = [prefix]
    rewritten_frameworks = set()
    for start, end in zip(starts, starts[1:] + [len(contract)]):
        section = contract[start:end]
        header, _, _ = section.lstrip().partition("\n")
        if ADAPTER_TABLE_HEADER.fullmatch(header):
            frameworks = ADAPTER_FRAMEWORK.findall(section)
            if (
                len(frameworks) != 1
                or frameworks[0] in rewritten_frameworks
                or section.count(OLD_ADAPTER) != 1
            ):
                raise ValueError("component.toml raw contract source has changed")
            framework = frameworks[0]
            section = section.replace(
                OLD_ADAPTER, NEW_ADAPTER.replace("{framework}", framework), 1
            )
            rewritten_frameworks.add(framework)
        elif OLD_ADAPTER in section:
            raise ValueError("component.toml raw contract source has changed")
        pieces.append(section)
    if rewritten_frameworks != {"openclaw", "hermes"}:
        raise ValueError("component.toml raw contract source has changed")
    return "".join(pieces) + "\n" + normalized_layout


def _validate_raw_manifest(raw_manifest: dict, arch: str) -> None:
    component = raw_manifest.get("component")
    if not isinstance(component, dict):
        raise ValueError("raw contract must define a [component] table")
    platform = component.get("platform")
    if not isinstance(platform, dict):
        raise ValueError("raw contract must define a [component.platform] table")
    platform_os = platform.get("os")
    platform_arch = platform.get("arch")
    if (
        not isinstance(platform_os, list)
        or not all(isinstance(item, str) for item in platform_os)
        or not isinstance(platform_arch, list)
        or not all(isinstance(item, str) for item in platform_arch)
    ):
        raise ValueError("raw contract platform.os and platform.arch must be string lists")
    if "linux" not in platform_os or arch not in platform_arch:
        raise ValueError(f"raw contract does not support linux/{arch}")
    adapters = raw_manifest.get("adapters")
    if (
        not isinstance(adapters, list)
        or not adapters
        or not all(isinstance(item, dict) for item in adapters)
    ):
        raise ValueError("raw contract must define [[adapters]] tables")
    frameworks = set()
    for adapter in adapters:
        framework = adapter.get("framework")
        if (
            not isinstance(framework, str)
            or framework not in {"openclaw", "hermes"}
            or framework in frameworks
            or adapter.get("source") != ".anolisa"
            or adapter.get("dest") != f"{{datadir}}/adapters/os-skills/{framework}"
        ):
            raise ValueError("raw adapter path does not match the package layout")
        frameworks.add(framework)
    if frameworks != {"openclaw", "hermes"}:
        raise ValueError("raw contract must define openclaw and hermes adapters")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def decode_git_path(raw: bytes) -> str:
    """Decode one NUL-delimited path from ``git ls-files -z``.

    Git emits raw path bytes regardless of locale. Decode them as UTF-8 (the
    repository's path encoding) rather than via ``os.fsdecode``, whose result
    depends on the process locale: under C it applies ``surrogateescape`` and
    yields lone surrogates that make the SBOM name diverge from the tar member
    name (#10783).
    """
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError(f"git path is not valid UTF-8: {raw!r}") from error


def package(source: Path, output: Path, version: str, arch: str, epoch: int) -> Path:
    released = read_catalog(source)
    check_payload(source, released)
    with (source / "component.toml").open("r", encoding="utf-8", newline="") as handle:
        raw_component_toml = handle.read()
    source_contract = release_manifest(raw_component_toml, released)
    manifest = tomllib.loads(source_contract)
    _validate_source_manifest(manifest, version)
    with Path(__file__).with_name("layout.toml").open(
        "r", encoding="utf-8", newline=""
    ) as handle:
        layout_text = handle.read()
    contract = _rewrite_raw_contract(source_contract, layout_text)
    raw_manifest = tomllib.loads(contract)
    _validate_raw_manifest(raw_manifest, arch)
    result = subprocess.run(
        ["git", "ls-files", "-z", "--", "."], cwd=source, check=True, capture_output=True
    )
    # git ls-files -z writes raw path bytes (UTF-8 for UTF-8 filenames) and is
    # locale-independent. Decode them explicitly as UTF-8 instead of using
    # os.fsdecode(), which follows the locale: under the C locale it applies
    # surrogateescape and yields lone surrogates (e.g. "\\udcc3\\udca9" for
    # "é"). tarfile then encodes those surrogates back to the real UTF-8 bytes
    # while json.dumps() keeps the escapes, so the SBOM name no longer matches
    # the tar member. A UTF-8 path must decode to the same Unicode string in
    # every locale so both inventories agree.
    # Keep raw bytes for filesystem access: under the C locale the process
    # filesystem encoding is ASCII, so a decoded Unicode path cannot be passed
    # to os.stat/open. Byte paths address the file exactly regardless of locale.
    # Decode to Unicode only for the tar/SBOM names, where UTF-8 is required.
    tracked_bytes = sorted(name for name in result.stdout.split(b"\0") if name)
    tracked = {decode_git_path(name) for name in tracked_bytes}
    if any((directory / "SKILL.md").as_posix() not in tracked for directory in released):
        raise ValueError("every released SKILL.md must be tracked")
    source_bytes = os.fsencode(source)
    files = {".anolisa/component.toml": contract.encode("utf-8")}
    for directory in released:
        for raw_name in tracked_bytes:
            path = decode_git_path(raw_name)
            directory_prefix = os.fsencode(f"{directory.as_posix()}/")
            if not raw_name.startswith(directory_prefix):
                continue
            source_file = os.path.join(source_bytes, raw_name)
            if not os.path.isfile(source_file) or os.path.islink(source_file):
                raise ValueError(f"skill payload must be a regular file: {path}")
            relative = Path(raw_name[len(directory_prefix):].decode("utf-8"))
            destination = f"share/anolisa/skills/{directory.name}/{relative}"
            if destination in files:
                raise ValueError(f"duplicate package path: {destination}")
            with open(source_file, "rb") as handle:
                files[destination] = handle.read()
    archive_name = f"os-skills-{version}-linux-{arch}.tar.gz"
    output.mkdir(parents=True, exist_ok=True)
    archive = output / archive_name
    directories = {"."}
    for name in files:
        directories.update(str(parent) for parent in Path(name).parents)
    with tempfile.TemporaryDirectory(dir=output) as temporary:
        staged = Path(temporary) / archive_name
        with staged.open("wb") as raw, gzip.GzipFile(
            filename="", mode="wb", fileobj=raw, mtime=0
        ) as compressed:
            # tarfile encodes member names with the passed encoding (default:
            # the filesystem encoding). Force UTF-8 so tar names match the
            # UTF-8 SBOM names even under LC_ALL=C, where the default is ASCII.
            with tarfile.open(
                fileobj=compressed,
                mode="w",
                format=tarfile.GNU_FORMAT,
                encoding="utf-8",
            ) as tar:
                for name in sorted(directories | files.keys()):
                    entry = tarfile.TarInfo("." if name == "." else f"./{name}")
                    entry.mtime = epoch
                    if name in directories:
                        entry.type, entry.mode = tarfile.DIRTYPE, 0o755
                        tar.addfile(entry)
                    else:
                        data = files[name]
                        entry.mode = 0o755 if name.endswith((".sh", ".py")) else 0o644
                        entry.size = len(data)
                        tar.addfile(entry, io.BytesIO(data))
        staged.replace(archive)
    archive_hash = sha256(archive.read_bytes())
    _write_text_atomic(
        output / f"{archive_name}.sha256",
        f"{archive_hash}  {archive_name}\n",
    )
    identity = f"os-skills-{version}-linux-{arch}-tar"
    components = [
        {
            "type": "file",
            "name": name,
            "bom-ref": f"{identity}/{name}",
            "hashes": [{"alg": "SHA-256", "content": sha256(data)}],
        }
        for name, data in sorted(files.items())
    ]
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, archive_hash)}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.fromtimestamp(epoch, datetime.UTC).isoformat(),
            "tools": [{"vendor": "ANOLISA", "name": "os-skills-packager", "version": "1"}],
            "component": {
                "type": "application",
                "name": "os-skills",
                "version": version,
                "bom-ref": identity,
                "hashes": [{"alg": "SHA-256", "content": archive_hash}],
                "properties": [
                    {"name": "anolisa:artifact:name", "value": archive_name},
                    {"name": "anolisa:target:os", "value": "linux"},
                    {"name": "anolisa:target:arch", "value": arch},
                ],
            },
        },
        "components": components,
        "dependencies": [{"ref": identity, "dependsOn": [c["bom-ref"] for c in components]}]
        + [{"ref": c["bom-ref"], "dependsOn": []} for c in components],
    }
    sbom_path = output / f"{archive_name}.cdx.json"
    sbom_text = json.dumps(sbom, sort_keys=True, separators=(",", ":")) + "\n"
    _write_text_atomic(sbom_path, sbom_text)
    _write_text_atomic(
        output / f"{sbom_path.name}.sha256",
        f"{sha256(sbom_text.encode('utf-8'))}  {sbom_path.name}\n",
    )
    return archive


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-dir", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--target-arch", choices=("x86_64", "aarch64"), required=True)
    parser.add_argument("--epoch", type=int, required=True)
    args = parser.parse_args()
    if args.epoch < 0:
        parser.error("epoch must be non-negative")
    try:
        print(package(args.source_dir, args.output_dir, args.version, args.target_arch, args.epoch))
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"ERROR: {error}\n")
