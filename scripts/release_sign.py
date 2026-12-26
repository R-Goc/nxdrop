#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""ML-DSA-87 (FIPS 204) release manifest and signature helper for nxdrop."""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

MANIFEST_HEADER = "nxdrop-release-manifest-v1"
SIG_HEADER = "nxdrop-sig-v1"
ALG_NAME = "ml-dsa-87"
ML_DSA_87_PUBKEY_BYTES = 2592
ML_DSA_87_SIG_BYTES = 4627
# ASN.1 DER SubjectPublicKeyInfo prefix for id-ml-dsa-87 (OID 2.16.840.1.101.3.4.3.19)
ML_DSA_87_SPKI_PREFIX = bytes.fromhex("30820a32300b060960864801650304031303820a2100")
MAX_MANIFEST_BYTES = 16 * 1024
MAX_SIG_FILE_BYTES = 32 * 1024
MAX_SIGNATURES = 4
MAX_ARCHIVE_BYTES = 32 * 1024 * 1024
MAX_BINARY_BYTES = 64 * 1024 * 1024

RE_SAFE_ID = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
RE_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
RE_SEMVER = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$")
RE_ISO8601_UTC = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
RE_LOWER_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def fail(msg: str) -> None:
    print(f"error: {msg}", file=sys.stderr)
    raise SystemExit(1)


def run_openssl(args: list[str], *, input_bytes: bytes | None = None) -> bytes:
    proc = subprocess.run(
        ["openssl", *args],
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"openssl {' '.join(args)} failed: {stderr}")
    return proc.stdout


def validate_key_id(key_id: str) -> str:
    if not RE_SAFE_ID.fullmatch(key_id):
        raise ValueError(f"invalid key-id {key_id!r} (allowed: [A-Za-z0-9._-] len 1..64)")
    return key_id


def validate_tag_and_channel(tag: str, channel: str) -> tuple[str, bool]:
    if not tag.startswith("v"):
        raise ValueError(f"tag must start with 'v' (got {tag!r})")
    version = tag[1:]
    m = RE_SEMVER.fullmatch(version)
    if not m:
        raise ValueError(f"invalid canonical semver in tag {tag!r}")
    prerelease = m.group(4)
    if prerelease is not None:
        for ident in prerelease.split("."):
            if ident.isdigit() and len(ident) > 1 and ident.startswith("0"):
                raise ValueError(f"numeric prerelease identifier has leading zero in {tag!r}")
    if channel not in ("stable", "prerelease"):
        raise ValueError(f"channel must be 'stable' or 'prerelease' (got {channel!r})")
    if prerelease is not None and channel != "prerelease":
        raise ValueError(f"prerelease tag {tag!r} must use channel 'prerelease'")
    return version, prerelease is not None


def write_private_file_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def write_file_atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o644)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def extract_raw_mldsa87_pubkey(private_key_path: Path) -> bytes:
    spki = run_openssl(["pkey", "-in", str(private_key_path), "-pubout", "-outform", "DER"])
    expected_len = len(ML_DSA_87_SPKI_PREFIX) + ML_DSA_87_PUBKEY_BYTES
    if len(spki) != expected_len:
        raise ValueError(f"unexpected ML-DSA-87 SPKI DER length {len(spki)} (expected {expected_len})")
    if not spki.startswith(ML_DSA_87_SPKI_PREFIX):
        raise ValueError("unexpected ML-DSA-87 SPKI DER header bytes")
    return spki[len(ML_DSA_87_SPKI_PREFIX) :]


def render_release_keys_header(key_id: str, raw_pubkey: bytes) -> str:
    if len(raw_pubkey) != ML_DSA_87_PUBKEY_BYTES:
        raise ValueError(f"raw public key must be {ML_DSA_87_PUBKEY_BYTES} bytes")
    sym_suffix = re.sub(r"[^A-Za-z0-9_]", "_", key_id)
    lines = [
        "// SPDX-License-Identifier: BSD-3-Clause",
        "",
        "#pragma once",
        "",
        "#include <array>",
        "#include <cstdint>",
        "#include <span>",
        "#include <update/ReleaseSignature.hpp>",
        "",
        "namespace nxdrop {",
        "",
        f"inline constexpr std::array<std::uint8_t, {ML_DSA_87_PUBKEY_BYTES}> kReleaseKey_{sym_suffix}_PubKey = {{",
    ]
    for off in range(0, len(raw_pubkey), 16):
        chunk = ", ".join(f"0x{b:02x}" for b in raw_pubkey[off : off + 16])
        lines.append(f"    {chunk},")
    lines.extend(
        [
            "};",
            "",
            "inline constexpr std::array<TrustedReleaseKey, 1> kDefaultTrustedReleaseKeysData = {{",
            "    TrustedReleaseKey{",
            f'        .key_id = "{key_id}",',
            "        .algorithm = ReleaseSignatureAlgorithm::MlDsa87,",
            f"        .public_key = kReleaseKey_{sym_suffix}_PubKey,",
            "    },",
            "}};",
            "",
            "inline constexpr std::span<const TrustedReleaseKey> kDefaultTrustedReleaseKeys = "
            "kDefaultTrustedReleaseKeysData;",
            "",
            "} // namespace nxdrop",
            "",
        ]
    )
    return "\n".join(lines)


def sha256_file(path: Path) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            h.update(chunk)
    return h.hexdigest(), total


def parse_bin_sha256_meta(path: Path) -> tuple[str, int]:
    text = path.read_text(encoding="ascii").strip()
    parts = text.split()
    if len(parts) != 2:
        raise ValueError(f"{path}: expected '<sha256> <size>', got {text!r}")
    digest, size_str = parts
    if not RE_LOWER_HEX64.fullmatch(digest):
        raise ValueError(f"{path}: invalid lowercase SHA-256 digest {digest!r}")
    if not size_str.isdigit() or size_str.startswith("0"):
        raise ValueError(f"{path}: invalid binary size {size_str!r}")
    size = int(size_str)
    if size <= 0 or size > MAX_BINARY_BYTES:
        raise ValueError(f"{path}: binary size {size} out of bounds")
    return digest, size


def parse_sig_file(text: bytes) -> list[tuple[str, str, bytes]]:
    if not text:
        raise ValueError("signature file is empty")
    if len(text) > MAX_SIG_FILE_BYTES:
        raise ValueError("signature file exceeds 32 KiB limit")
    for b in text:
        if b != 0x0A and (b < 0x20 or b > 0x7E):
            raise ValueError("signature file must be strict ASCII with LF line endings")
    decoded = text.decode("ascii")
    if decoded.endswith("\n"):
        decoded = decoded[:-1]
    if not decoded:
        raise ValueError("signature file is empty")
    lines = decoded.split("\n")
    if any(not line for line in lines):
        raise ValueError("signature file contains empty lines")
    if lines[0] != SIG_HEADER:
        raise ValueError(f"invalid signature header {lines[0]!r}")
    if len(lines) < 2 or len(lines) - 1 > MAX_SIGNATURES:
        raise ValueError(f"signature count must be between 1 and {MAX_SIGNATURES}")

    entries: list[tuple[str, str, bytes]] = []
    seen_ids: set[str] = set()
    for line in lines[1:]:
        parts = line.split(" ")
        if len(parts) != 3:
            raise ValueError("malformed signature line")
        alg, key_id, b64 = parts
        if alg != ALG_NAME:
            raise ValueError(f"unsupported signature algorithm {alg!r}")
        validate_key_id(key_id)
        if key_id in seen_ids:
            raise ValueError(f"duplicate key_id {key_id!r} in signature file")
        seen_ids.add(key_id)
        try:
            raw_sig = base64.b64decode(b64.encode("ascii"), validate=True)
        except (binascii.Error, UnicodeEncodeError) as exc:
            raise ValueError(f"invalid base64 signature for {key_id!r}: {exc}") from exc
        if base64.b64encode(raw_sig).decode("ascii") != b64:
            raise ValueError(f"non-canonical base64 signature for {key_id!r}")
        if len(raw_sig) != ML_DSA_87_SIG_BYTES:
            raise ValueError(
                f"invalid ML-DSA-87 signature length {len(raw_sig)} for {key_id!r} (expected {ML_DSA_87_SIG_BYTES})"
            )
        entries.append((alg, key_id, raw_sig))
    return entries


def cmd_keygen(args: argparse.Namespace) -> None:
    key_id = validate_key_id(args.key_id)
    private_out = Path(args.private_out)
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_priv = Path(tmpdir) / "priv.pem"
        run_openssl(["genpkey", "-algorithm", "ML-DSA-87", "-out", str(tmp_priv)])
        priv_bytes = tmp_priv.read_bytes()
        write_private_file_atomic(private_out, priv_bytes)
        raw_pubkey = extract_raw_mldsa87_pubkey(tmp_priv)

    header = render_release_keys_header(key_id, raw_pubkey)
    if args.header_out:
        write_file_atomic(Path(args.header_out), header.encode("ascii"))
    else:
        sys.stdout.write(header)


def cmd_manifest(args: argparse.Namespace) -> None:
    version, _is_pre = validate_tag_and_channel(args.tag, args.channel)
    if not RE_ISO8601_UTC.fullmatch(args.published_at):
        raise ValueError(f"published-at must match YYYY-MM-DDTHH:MM:SSZ (got {args.published_at!r})")
    dist_dir = Path(args.dist_dir)
    if not dist_dir.is_dir():
        raise ValueError(f"dist directory does not exist: {dist_dir}")

    prefix = f"nxdrop-{args.tag}-"
    suffix = ".tar.zst"
    artifacts: list[tuple[str, str]] = []
    for archive_path in sorted(dist_dir.glob(f"{prefix}*{suffix}"), key=lambda p: p.name):
        name = archive_path.name
        if not RE_SAFE_NAME.fullmatch(name) or ".." in name:
            raise ValueError(f"unsafe archive filename {name!r}")
        target = name[len(prefix) : -len(suffix)]
        if not RE_SAFE_NAME.fullmatch(target) or ".." in target:
            raise ValueError(f"invalid target {target!r} derived from {name!r}")
        pkg_name = name[: -len(suffix)]
        bin_meta_path = dist_dir / f"{pkg_name}.bin.sha256"
        if not bin_meta_path.is_file():
            raise ValueError(f"missing binary checksum metadata file: {bin_meta_path}")
        archive_sha256, archive_size = sha256_file(archive_path)
        if archive_size <= 0 or archive_size > MAX_ARCHIVE_BYTES:
            raise ValueError(f"archive {name} size {archive_size} out of bounds")
        bin_sha256, bin_size = parse_bin_sha256_meta(bin_meta_path)
        line = (
            f"artifact {target} "
            f"archive={name} "
            f"archive_sha256={archive_sha256} "
            f"archive_size={archive_size} "
            f"binary_sha256={bin_sha256} "
            f"binary_size={bin_size}"
        )
        artifacts.append((target, line))

    if not artifacts:
        raise ValueError(f"no release archives matching {prefix}*{suffix} found in {dist_dir}")
    artifacts.sort(key=lambda item: item[0])

    lines = [
        MANIFEST_HEADER,
        f"tag={args.tag}",
        f"version={version}",
        f"channel={args.channel}",
        f"published_at={args.published_at}",
        *(line for _, line in artifacts),
    ]
    content = ("\n".join(lines) + "\n").encode("ascii")
    if len(content) > MAX_MANIFEST_BYTES:
        raise ValueError(f"generated manifest exceeds {MAX_MANIFEST_BYTES} bytes")
    write_file_atomic(Path(args.out), content)


def cmd_sign(args: argparse.Namespace) -> None:
    key_id = validate_key_id(args.key_id)
    manifest_path = Path(args.manifest)
    manifest_bytes = manifest_path.read_bytes()
    if not manifest_bytes or len(manifest_bytes) > MAX_MANIFEST_BYTES:
        raise ValueError(f"manifest size {len(manifest_bytes)} out of bounds")

    private_key = Path(args.private_key)
    out_path = Path(args.out)

    existing_entries: list[tuple[str, str, bytes]] = []
    if args.append and out_path.exists():
        existing_entries = parse_sig_file(out_path.read_bytes())
        if any(eid == key_id for _, eid, _ in existing_entries):
            raise ValueError(f"duplicate key_id {key_id!r} already present in {out_path}")
        if len(existing_entries) >= MAX_SIGNATURES:
            raise ValueError(f"signature file already contains maximum {MAX_SIGNATURES} signatures")

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_sig = Path(tmpdir) / "sig.bin"
        run_openssl(
            [
                "pkeyutl",
                "-sign",
                "-inkey",
                str(private_key),
                "-rawin",
                "-in",
                str(manifest_path),
                "-out",
                str(tmp_sig),
            ]
        )
        raw_sig = tmp_sig.read_bytes()

    if len(raw_sig) != ML_DSA_87_SIG_BYTES:
        raise ValueError(f"unexpected ML-DSA-87 signature length {len(raw_sig)} (expected {ML_DSA_87_SIG_BYTES})")

    b64 = base64.b64encode(raw_sig).decode("ascii")
    new_line = f"{ALG_NAME} {key_id} {b64}"

    out_lines = [SIG_HEADER]
    for alg, eid, esig in existing_entries:
        out_lines.append(f"{alg} {eid} {base64.b64encode(esig).decode('ascii')}")
    out_lines.append(new_line)
    out_bytes = ("\n".join(out_lines) + "\n").encode("ascii")
    if len(out_bytes) > MAX_SIG_FILE_BYTES:
        raise ValueError(f"signature file exceeds {MAX_SIG_FILE_BYTES} bytes")
    write_file_atomic(out_path, out_bytes)


def cmd_verify(args: argparse.Namespace) -> None:
    manifest_path = Path(args.manifest)
    manifest_bytes = manifest_path.read_bytes()
    if not manifest_bytes or len(manifest_bytes) > MAX_MANIFEST_BYTES:
        raise ValueError(f"manifest size {len(manifest_bytes)} out of bounds")

    entries = parse_sig_file(Path(args.sig).read_bytes())
    if args.key_id is not None:
        validate_key_id(args.key_id)
        entries = [e for e in entries if e[1] == args.key_id]
        if not entries:
            raise ValueError(f"key_id {args.key_id!r} not found in signature file")

    pub_pem = Path(args.public_key_pem)
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_sig = Path(tmpdir) / "sig.bin"
        for _alg, key_id, raw_sig in entries:
            tmp_sig.write_bytes(raw_sig)
            proc = subprocess.run(
                [
                    "openssl",
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-inkey",
                    str(pub_pem),
                    "-rawin",
                    "-in",
                    str(manifest_path),
                    "-sigfile",
                    str(tmp_sig),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            if proc.returncode == 0:
                print(f"verified: {key_id}")
                return
    raise ValueError("signature verification failed")


def cmd_self_test(_args: argparse.Namespace) -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        priv_a = root / "a.pem"
        pub_a = root / "a.pub.pem"
        hdr_a = root / "ReleaseKeysA.hpp"
        priv_b = root / "b.pem"
        pub_b = root / "b.pub.pem"
        hdr_b = root / "ReleaseKeysB.hpp"

        cmd_keygen(argparse.Namespace(key_id="key-2026a", private_out=str(priv_a), header_out=str(hdr_a)))
        cmd_keygen(argparse.Namespace(key_id="key-2026b", private_out=str(priv_b), header_out=str(hdr_b)))
        assert (priv_a.stat().st_mode & 0o777) == 0o600
        assert "kDefaultTrustedReleaseKeys" in hdr_a.read_text(encoding="ascii")
        assert "kDefaultTrustedReleaseKeys" in hdr_b.read_text(encoding="ascii")

        pub_a.write_bytes(run_openssl(["pkey", "-in", str(priv_a), "-pubout"]))
        pub_b.write_bytes(run_openssl(["pkey", "-in", str(priv_b), "-pubout"]))

        dist = root / "dist"
        dist.mkdir()
        for target, payload in (("linux-x86_64", b"archive-x86"), ("linux-arm64", b"archive-arm")):
            pkg = f"nxdrop-v0.2.0-{target}"
            (dist / f"{pkg}.tar.zst").write_bytes(payload)
            bin_bytes = b"binary-" + target.encode("ascii")
            bin_sha = hashlib.sha256(bin_bytes).hexdigest()
            (dist / f"{pkg}.bin.sha256").write_text(f"{bin_sha} {len(bin_bytes)}\n", encoding="ascii")

        manifest = root / "RELEASE_MANIFEST.txt"
        sig = root / "RELEASE_MANIFEST.txt.sig"
        cmd_manifest(
            argparse.Namespace(
                tag="v0.2.0",
                channel="stable",
                published_at="2026-12-25T20:00:00Z",
                dist_dir=str(dist),
                out=str(manifest),
            )
        )
        cmd_sign(
            argparse.Namespace(
                manifest=str(manifest),
                key_id="key-2026a",
                private_key=str(priv_a),
                out=str(sig),
                append=False,
            )
        )
        cmd_sign(
            argparse.Namespace(
                manifest=str(manifest),
                key_id="key-2026b",
                private_key=str(priv_b),
                out=str(sig),
                append=True,
            )
        )

        # Dual-signed manifest verifies against either key individually
        cmd_verify(
            argparse.Namespace(
                manifest=str(manifest), sig=str(sig), public_key_pem=str(pub_a), key_id="key-2026a"
            )
        )
        cmd_verify(
            argparse.Namespace(
                manifest=str(manifest), sig=str(sig), public_key_pem=str(pub_b), key_id="key-2026b"
            )
        )
        cmd_verify(argparse.Namespace(manifest=str(manifest), sig=str(sig), public_key_pem=str(pub_b), key_id=None))

        # Duplicate key_id append must fail
        try:
            cmd_sign(
                argparse.Namespace(
                    manifest=str(manifest),
                    key_id="key-2026b",
                    private_key=str(priv_b),
                    out=str(sig),
                    append=True,
                )
            )
        except ValueError:
            pass
        else:
            raise AssertionError("duplicate key_id append should have failed")

        # Tampered manifest must fail verify
        tampered = root / "RELEASE_MANIFEST.tampered.txt"
        tampered.write_bytes(manifest.read_bytes().replace(b"v0.2.0", b"v0.2.1", 1))
        try:
            cmd_verify(
                argparse.Namespace(
                    manifest=str(tampered), sig=str(sig), public_key_pem=str(pub_a), key_id="key-2026a"
                )
            )
        except ValueError:
            pass
        else:
            raise AssertionError("tampered manifest verification should have failed")

    print("self-test passed")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="nxdrop ML-DSA-87 release manifest and signing tool")
    sub = parser.add_subparsers(dest="command", required=True)

    p_keygen = sub.add_parser("keygen", help="Generate an ML-DSA-87 keypair and optional ReleaseKeys.hpp")
    p_keygen.add_argument("--key-id", required=True)
    p_keygen.add_argument("--private-out", required=True)
    p_keygen.add_argument("--header-out")
    p_keygen.set_defaults(func=cmd_keygen)

    p_manifest = sub.add_parser("manifest", help="Generate canonical RELEASE_MANIFEST.txt from dist/")
    p_manifest.add_argument("--tag", required=True)
    p_manifest.add_argument("--channel", required=True, choices=["stable", "prerelease"])
    p_manifest.add_argument("--published-at", required=True)
    p_manifest.add_argument("--dist-dir", required=True)
    p_manifest.add_argument("--out", required=True)
    p_manifest.set_defaults(func=cmd_manifest)

    p_sign = sub.add_parser("sign", help="Sign RELEASE_MANIFEST.txt with ML-DSA-87")
    p_sign.add_argument("--manifest", required=True)
    p_sign.add_argument("--key-id", required=True)
    p_sign.add_argument("--private-key", required=True)
    p_sign.add_argument("--out", required=True)
    p_sign.add_argument("--append", action="store_true")
    p_sign.set_defaults(func=cmd_sign)

    p_verify = sub.add_parser("verify", help="Verify RELEASE_MANIFEST.txt signature")
    p_verify.add_argument("--manifest", required=True)
    p_verify.add_argument("--sig", required=True)
    p_verify.add_argument("--public-key-pem", required=True)
    p_verify.add_argument("--key-id")
    p_verify.set_defaults(func=cmd_verify)

    p_selftest = sub.add_parser("self-test", help="Run end-to-end keygen/manifest/sign/dual-sign/verify test")
    p_selftest.set_defaults(func=cmd_self_test)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        args.func(args)
    except Exception as exc:
        fail(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
