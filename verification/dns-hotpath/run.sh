#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${REPO_ROOT}/build/fuzz-dns-hotpath"
ART_DIR="${OUT_DIR}/artifacts"
TARGET="${1:-all}"

RUNS="${NXDROP_FUZZ_RUNS:-200000}"
MAX_TIME="${NXDROP_FUZZ_TIME:-0}"
MAX_LEN="${NXDROP_FUZZ_MAX_LEN:-4096}"
JOBS="${NXDROP_FUZZ_JOBS:-1}"
SEED="${NXDROP_FUZZ_SEED:-}"

mkdir -p "${OUT_DIR}/corpus_dns" "${OUT_DIR}/corpus_rules" "${OUT_DIR}/corpus_fetcher" "${ART_DIR}"

# Generate minimal seed corpora if empty.
python3 - "${OUT_DIR}" << 'PYEOF'
import pathlib, struct, sys

base = pathlib.Path(sys.argv[1])

def encode_name(name: str) -> bytes:
    buf = bytearray()
    for lbl in name.split("."):
        if lbl:
            b = lbl.encode("ascii")
            buf.append(len(b))
            buf.extend(b)
    buf.append(0)
    return bytes(buf)

dns_dir = base / "corpus_dns"
if not any(dns_dir.iterdir()):
    qname = encode_name("ExAmPlE.CoM")
    opt = b"\x00" + struct.pack("!HHIH", 41, 1232, 0x00008000, 0)
    (dns_dir / "query_edns_ad1.bin").write_bytes(
        struct.pack("!HHHHHH", 0xABCD, 0x0120, 1, 0, 0, 1) + qname + struct.pack("!HH", 1, 1) + opt
    )
    (dns_dir / "query_aaaa.bin").write_bytes(
        struct.pack("!HHHHHH", 0x1234, 0x0120, 1, 0, 0, 0) + encode_name("ads.tracker.net") + struct.pack("!HH", 28, 1)
    )
    resp_hdr = struct.pack("!HHHHHH", 0x5555, 0x81A0, 1, 2, 0, 1)
    q_sec = encode_name("www.example.com") + struct.pack("!HH", 1, 1)
    cname_target = encode_name("cdn.example.net")
    ans1 = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 300, len(cname_target)) + cname_target
    ans2 = encode_name("cdn.example.net") + struct.pack("!HHIH", 1, 1, 120, 4) + bytes([93, 184, 216, 34])
    (dns_dir / "resp_cname_a_opt.bin").write_bytes(resp_hdr + q_sec + ans1 + ans2 + opt)
    (dns_dir / "malformed_loop.bin").write_bytes(
        struct.pack("!HHHHHH", 0x9999, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 1, 1)
    )

rules_dir = base / "corpus_rules"
if not any(rules_dir.iterdir()):
    (rules_dir / "adguard_mix.txt").write_bytes(
        b"0.0.0.0 bad.example.com\n"
        b"||ads.example.org^$dnstype=A|AAAA,client='192.168.1.0/24'\n"
        b"@@||ok.ads.example.org^$important\n"
        b"/^track[0-9]+\\.example\\.net$/$dnsrewrite=NOERROR;A;1.2.3.4\n"
        b"1700000000 aa:bb:cc:dd:ee:ff 192.168.1.10 laptop *\n"
        b"\x00sub.ads.example.org"
    )

fetch_dir = base / "corpus_fetcher"
if not any(fetch_dir.iterdir()):
    (fetch_dir / "http1_cl.bin").write_bytes(
        b"\x02HTTP/1.1 200 OK\r\nContent-Length: 14\r\nETag: \"v1\"\r\n\r\n||ad.example^\n"
    )
    (fetch_dir / "http1_chunked.bin").write_bytes(
        b"\x02HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    )
    (fetch_dir / "chunk_overflow.bin").write_bytes(
        b"\x01ffffffffffffffff\r\nabc\r\n0\r\n\r\n"
    )
PYEOF

COMMON_FLAGS=(
    -std=c++23 -O1 -g
    -fsanitize=fuzzer,address,undefined
    -fno-omit-frame-pointer
    -Wall -Wextra -Werror
    -I"${REPO_ROOT}/src"
)

HTTPLIB_INC=""
if [[ -d "${REPO_ROOT}/build/dev/_deps/httplib-src" ]]; then
    HTTPLIB_INC="-isystem ${REPO_ROOT}/build/dev/_deps/httplib-src"
fi

build_dns() {
    clang++ "${COMMON_FLAGS[@]}" \
        "${REPO_ROOT}/verification/dns-hotpath/fuzz_dns_hotpath.cpp" \
        "${REPO_ROOT}/src/dns/DnsMessage.cpp" \
        "${REPO_ROOT}/src/dns/DnsCache.cpp" \
        -o "${OUT_DIR}/fuzz_dns_hotpath"
}

build_rules() {
    clang++ "${COMMON_FLAGS[@]}" -DPCRE2_CODE_UNIT_WIDTH=8 \
        "${REPO_ROOT}/verification/dns-hotpath/fuzz_rule_engine.cpp" \
        "${REPO_ROOT}/src/rules/RuleParser.cpp" \
        "${REPO_ROOT}/src/rules/RuleEngine.cpp" \
        "${REPO_ROOT}/src/rules/ServiceCatalog.cpp" \
        "${REPO_ROOT}/src/rules/BinaryFuseFilter.cpp" \
        "${REPO_ROOT}/src/rules/ClientMatcher.cpp" \
        "${REPO_ROOT}/src/transport/UpstreamEndpoint.cpp" \
        "${REPO_ROOT}/src/io/SocketUtil.cpp" \
        "${REPO_ROOT}/src/dns/DnsMessage.cpp" \
        -lpcre2-8 \
        -o "${OUT_DIR}/fuzz_rule_engine"
}

build_fetcher() {
    # shellcheck disable=SC2086
    clang++ "${COMMON_FLAGS[@]}" ${HTTPLIB_INC} \
        "${REPO_ROOT}/verification/dns-hotpath/fuzz_list_fetcher.cpp" \
        "${REPO_ROOT}/src/rules/ListFetcher.cpp" \
        -lssl -lcrypto \
        -o "${OUT_DIR}/fuzz_list_fetcher"
}

run_fuzzer() {
    local name="$1"
    local corpus="$2"
    local dict_file="$3"
    local args=(
        "${corpus}"
        "-max_len=${MAX_LEN}"
        "-timeout=5"
        "-artifact_prefix=${ART_DIR}/${name}-"
        "-print_final_stats=1"
    )
    if [[ -f "${dict_file}" ]]; then
        args+=("-dict=${dict_file}")
    fi
    if [[ "${MAX_TIME}" != "0" ]]; then
        args+=("-max_total_time=${MAX_TIME}")
    else
        args+=("-runs=${RUNS}")
    fi
    if [[ -n "${SEED}" ]]; then
        args+=("-seed=${SEED}")
    fi
    if [[ "${JOBS}" -gt 1 ]]; then
        args+=("-jobs=${JOBS}" "-workers=${JOBS}")
    fi
    "${OUT_DIR}/${name}" "${args[@]}"
}

DICT_DIR="${REPO_ROOT}/verification/dns-hotpath/dicts"

case "${TARGET}" in
    dns)
        build_dns
        run_fuzzer "fuzz_dns_hotpath" "${OUT_DIR}/corpus_dns" "${DICT_DIR}/dns.dict"
        ;;
    rules)
        build_rules
        run_fuzzer "fuzz_rule_engine" "${OUT_DIR}/corpus_rules" "${DICT_DIR}/rules.dict"
        ;;
    fetcher)
        build_fetcher
        run_fuzzer "fuzz_list_fetcher" "${OUT_DIR}/corpus_fetcher" "${DICT_DIR}/fetcher.dict"
        ;;
    all)
        build_dns
        build_rules
        build_fetcher
        run_fuzzer "fuzz_dns_hotpath" "${OUT_DIR}/corpus_dns" "${DICT_DIR}/dns.dict"
        run_fuzzer "fuzz_rule_engine" "${OUT_DIR}/corpus_rules" "${DICT_DIR}/rules.dict"
        run_fuzzer "fuzz_list_fetcher" "${OUT_DIR}/corpus_fetcher" "${DICT_DIR}/fetcher.dict"
        ;;
    build-only)
        build_dns
        build_rules
        build_fetcher
        ;;
    *)
        echo "Usage: $0 [all|dns|rules|fetcher|build-only]" >&2
        exit 2
        ;;
esac
