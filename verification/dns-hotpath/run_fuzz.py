#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Build and run nxdrop LibFuzzer targets via the CMake Fuzz preset."""

from __future__ import annotations

import argparse
import os
import pathlib
import struct
import subprocess
import sys
from dataclasses import dataclass

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
BUILD_DIR = REPO_ROOT / "build" / "Fuzz"
BIN_DIR = BUILD_DIR / "bin"
ART_DIR = BUILD_DIR / "artifacts"
DICT_DIR = pathlib.Path(__file__).resolve().parent / "dicts"


@dataclass(frozen=True)
class FuzzTarget:
    key: str
    binary: str
    corpus: str
    dictionary: str


TARGETS: dict[str, FuzzTarget] = {
    "dns": FuzzTarget("dns", "fuzz_dns_hotpath", "corpus_dns", "dns.dict"),
    "rules": FuzzTarget("rules", "fuzz_rule_engine", "corpus_rules", "rules.dict"),
    "fetcher": FuzzTarget("fetcher", "fuzz_list_fetcher", "corpus_fetcher", "fetcher.dict"),
    "transport": FuzzTarget("transport", "fuzz_transport_and_stats", "corpus_transport", "transport_stats.dict"),
    "self_update": FuzzTarget("self_update", "fuzz_self_update", "corpus_self_update", ""),
}


def encode_dns_name(name: str) -> bytes:
    buf = bytearray()
    for label in name.split("."):
        if label:
            encoded = label.encode("ascii")
            buf.append(len(encoded))
            buf.extend(encoded)
    buf.append(0)
    return bytes(buf)


def ensure_seed_corpora() -> None:
    ART_DIR.mkdir(parents=True, exist_ok=True)
    for target in TARGETS.values():
        (BUILD_DIR / target.corpus).mkdir(parents=True, exist_ok=True)

    dns_dir = BUILD_DIR / TARGETS["dns"].corpus
    if not any(dns_dir.iterdir()):
        qname = encode_dns_name("ExAmPlE.CoM")
        opt = b"\x00" + struct.pack("!HHIH", 41, 1232, 0x00008000, 0)
        (dns_dir / "query_edns_ad1.bin").write_bytes(
            struct.pack("!HHHHHH", 0xABCD, 0x0120, 1, 0, 0, 1) + qname + struct.pack("!HH", 1, 1) + opt
        )
        (dns_dir / "query_aaaa.bin").write_bytes(
            struct.pack("!HHHHHH", 0x1234, 0x0120, 1, 0, 0, 0)
            + encode_dns_name("ads.tracker.net")
            + struct.pack("!HH", 28, 1)
        )
        resp_hdr = struct.pack("!HHHHHH", 0x5555, 0x81A0, 1, 2, 0, 1)
        q_sec = encode_dns_name("www.example.com") + struct.pack("!HH", 1, 1)
        cname_target = encode_dns_name("cdn.example.net")
        ans1 = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 300, len(cname_target)) + cname_target
        ans2 = encode_dns_name("cdn.example.net") + struct.pack("!HHIH", 1, 1, 120, 4) + bytes([93, 184, 216, 34])
        (dns_dir / "resp_cname_a_opt.bin").write_bytes(resp_hdr + q_sec + ans1 + ans2 + opt)
        (dns_dir / "malformed_loop.bin").write_bytes(
            struct.pack("!HHHHHH", 0x9999, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 1, 1)
        )

    rules_dir = BUILD_DIR / TARGETS["rules"].corpus
    if not any(rules_dir.iterdir()):
        (rules_dir / "adguard_mix.txt").write_bytes(
            b"0.0.0.0 bad.example.com\n"
            b"||ads.example.org^$dnstype=A|AAAA,client='192.168.1.0/24'\n"
            b"@@||ok.ads.example.org^$important\n"
            b"/^track[0-9]+\\.example\\.net$/$dnsrewrite=NOERROR;A;1.2.3.4\n"
            b"1700000000 aa:bb:cc:dd:ee:ff 192.168.1.10 laptop *\n"
            b"\x00sub.ads.example.org"
        )

    fetch_dir = BUILD_DIR / TARGETS["fetcher"].corpus
    if not any(fetch_dir.iterdir()):
        (fetch_dir / "http1_cl.bin").write_bytes(
            b'\x02HTTP/1.1 200 OK\r\nContent-Length: 14\r\nETag: "v1"\r\n\r\n||ad.example^\n'
        )
        (fetch_dir / "http1_chunked.bin").write_bytes(
            b"\x02HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
        )
        (fetch_dir / "chunk_overflow.bin").write_bytes(b"\x01ffffffffffffffff\r\nabc\r\n0\r\n\r\n")

    transport_dir = BUILD_DIR / TARGETS["transport"].corpus
    if not any(transport_dir.iterdir()):
        # Mode 0: valid NXSTAT01 binary stats payload (24 buckets + 3 small maps).
        buckets = b"".join(struct.pack("<qQQQQQ", 472222 + i, i, 0, 0, 0, i * 10) for i in range(24))
        key = b"example.com"
        one_map = struct.pack("<IH", 1, len(key)) + key + struct.pack("<Q", 42)
        empty_map = struct.pack("<I", 0)
        stats_blob = b"NXSTAT01" + struct.pack("<II", 1, 24) + buckets + one_map + empty_map + empty_map
        (transport_dir / "stats_valid.bin").write_bytes(b"\x00\x02" + stats_blob)
        # Mode 1: HTTP/2 client connection preface + empty SETTINGS frame.
        h2_preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + b"\x00\x00\x00\x04\x00\x00\x00\x00\x00"
        (transport_dir / "doh_srv_h2.bin").write_bytes(b"\x01" + h2_preface)
        # Mode 2: HTTP/2 server SETTINGS + HEADERS frame on stream 1.
        (transport_dir / "doh_cli_h2.bin").write_bytes(b"\x02\x12\x34\x00\x00\x00\x04\x00\x00\x00\x00\x00")
        # Mode 3: ALPN wire list + 2-byte length-prefixed DNS query.
        (transport_dir / "alpn_and_frame.bin").write_bytes(b"\x03\x03\x02h2\x03dot\x03doq")
        # Mode 4: Upstream URL.
        (transport_dir / "upstream_url.bin").write_bytes(b"\x04https://[2606:4700:4700::1111]:443/dns-query")

    upd_dir = BUILD_DIR / TARGETS["self_update"].corpus
    if not any(upd_dir.iterdir()):
        (upd_dir / "semver.bin").write_bytes(b"\x00v0.2.0-rc.1+build.42")
        (upd_dir / "releases_json.bin").write_bytes(
            b'\x01[{"tag_name":"v0.2.0","draft":false,"prerelease":false,"assets":[{"name":"nxdrop-v0.2.0-linux-x86_64.tar.zst","browser_download_url":"https://github.com/a.tar.zst"}]}]'
        )
        (upd_dir / "sha256sums.bin").write_bytes(
            b"\x02" + (b"0123456789abcdef" * 4) + b" *nxdrop-v0.2.0-linux-x86_64.tar.zst\n"
        )


def build_targets(selected: list[FuzzTarget]) -> None:
    if not (BUILD_DIR / "build.ninja").exists():
        subprocess.run(["cmake", "--preset", "Fuzz"], cwd=REPO_ROOT, check=True)
    cmd = ["cmake", "--build", "--preset", "Fuzz", "--target", *(t.binary for t in selected)]
    subprocess.run(cmd, cwd=REPO_ROOT, check=True)


def run_target(target: FuzzTarget, args: argparse.Namespace) -> None:
    corpus_dir = BUILD_DIR / target.corpus
    dict_path = DICT_DIR / target.dictionary
    cmd = [
        str(BIN_DIR / target.binary),
        str(corpus_dir),
        f"-max_len={args.max_len}",
        "-timeout=5",
        f"-artifact_prefix={ART_DIR / (target.binary + '-')}",
        "-print_final_stats=1",
    ]
    if target.dictionary and dict_path.is_file():
        cmd.append(f"-dict={dict_path}")
    if args.time > 0:
        cmd.append(f"-max_total_time={args.time}")
    else:
        cmd.append(f"-runs={args.runs}")
    if args.seed:
        cmd.append(f"-seed={args.seed}")
    if args.jobs > 1:
        cmd.extend([f"-jobs={args.jobs}", f"-workers={args.jobs}"])
    subprocess.run(cmd, check=True)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "target",
        nargs="?",
        default="all",
        choices=["all", "dns", "rules", "fetcher", "transport", "self_update", "build-only"],
        help="Fuzzer target to build and run (default: all)",
    )
    parser.add_argument("--runs", type=int, default=int(os.environ.get("NXDROP_FUZZ_RUNS", "200000")))
    parser.add_argument("--time", type=int, default=int(os.environ.get("NXDROP_FUZZ_TIME", "0")))
    parser.add_argument("--max-len", type=int, default=int(os.environ.get("NXDROP_FUZZ_MAX_LEN", "4096")))
    parser.add_argument("--jobs", type=int, default=int(os.environ.get("NXDROP_FUZZ_JOBS", "1")))
    parser.add_argument("--seed", default=os.environ.get("NXDROP_FUZZ_SEED", ""))
    parser.add_argument("--no-build", action="store_true", help="Skip CMake configure/build")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    selected = list(TARGETS.values()) if args.target in ("all", "build-only") else [TARGETS[args.target]]
    ensure_seed_corpora()
    if not args.no_build:
        build_targets(selected)
    if args.target == "build-only":
        return 0
    for target in selected:
        run_target(target, args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
