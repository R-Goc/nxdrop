#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${REPO_ROOT}/build/fuzz-dns-hotpath"
CORPUS_DIR="${OUT_DIR}/corpus"
BIN="${OUT_DIR}/fuzz_dns_hotpath"

RUNS="${NXDROP_FUZZ_RUNS:-200000}"
MAX_LEN="${NXDROP_FUZZ_MAX_LEN:-4096}"
SEED="${NXDROP_FUZZ_SEED:-1337}"

mkdir -p "${CORPUS_DIR}"

# Generate deterministic DNS seed corpus (query with AD=1+DO=1, A response, CNAME chain, compression loop).
python3 - "${CORPUS_DIR}" << 'PYEOF'
import pathlib, struct, sys

out = pathlib.Path(sys.argv[1])

def encode_name(name: str) -> bytes:
    buf = bytearray()
    for lbl in name.split("."):
        if lbl:
            b = lbl.encode("ascii")
            buf.append(len(b))
            buf.extend(b)
    buf.append(0)
    return bytes(buf)

# 1. Query with mixed-case QNAME, AD=1, and EDNS0 OPT DO=1
qname = encode_name("ExAmPlE.CoM")
opt = b"\x00" + struct.pack("!HHIH", 41, 1232, 0x00008000, 0)
seed1 = struct.pack("!HHHHHH", 0xABCD, 0x0120, 1, 0, 0, 1) + qname + struct.pack("!HH", 1, 1) + opt
(out / "query_edns_ad1.bin").write_bytes(seed1)

# 2. AAAA query with AD=1
seed2 = struct.pack("!HHHHHH", 0x1234, 0x0120, 1, 0, 0, 0) + encode_name("ads.tracker.net") + struct.pack("!HH", 28, 1)
(out / "query_aaaa.bin").write_bytes(seed2)

# 3. Response with CNAME + A + OPT
resp_hdr = struct.pack("!HHHHHH", 0x5555, 0x81A0, 1, 2, 0, 1)
q_sec = encode_name("www.example.com") + struct.pack("!HH", 1, 1)
cname_target = encode_name("cdn.example.net")
ans1 = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 300, len(cname_target)) + cname_target
ans2 = encode_name("cdn.example.net") + struct.pack("!HHIH", 1, 1, 120, 4) + bytes([93, 184, 216, 34])
(out / "resp_cname_a_opt.bin").write_bytes(resp_hdr + q_sec + ans1 + ans2 + opt)

# 4. Malformed compression pointer loop
loop_pkt = struct.pack("!HHHHHH", 0x9999, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 1, 1)
(out / "malformed_loop.bin").write_bytes(loop_pkt)
PYEOF

clang++ -std=c++23 -O1 -g \
    -fsanitize=fuzzer,address,undefined \
    -fno-omit-frame-pointer \
    -Wall -Wextra -Werror \
    -I"${REPO_ROOT}/src" \
    "${REPO_ROOT}/verification/dns-hotpath/fuzz_dns_hotpath.cpp" \
    "${REPO_ROOT}/src/dns/DnsMessage.cpp" \
    "${REPO_ROOT}/src/dns/DnsCache.cpp" \
    -o "${BIN}"

"${BIN}" "${CORPUS_DIR}" \
    -runs="${RUNS}" \
    -max_len="${MAX_LEN}" \
    -seed="${SEED}" \
    -timeout=5 \
    -print_final_stats=1
