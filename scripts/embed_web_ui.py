#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Bundle web/index.html + styles.css + app.js into a deterministic C++23 header.

Produces both uncompressed (std::string_view) and gzip-compressed (std::array<unsigned char, M>)
assets with zero narrowing warnings under -Wall -Wextra and clean clang-tidy output.
"""

from __future__ import annotations

import argparse
import gzip
import os
from pathlib import Path
import re
import sys


RE_LOCAL_LINK_STYLESHEET = re.compile(
    r"<link\b(?=[^>]*\brel\s*=\s*['\"]?stylesheet['\"]?)(?=[^>]*\bhref\s*=\s*['\"]([^'\"]+)['\"])[^>]*>",
    re.IGNORECASE,
)
RE_LOCAL_SCRIPT_SRC = re.compile(
    r"<script\b(?=[^>]*\bsrc\s*=\s*['\"]([^'\"]+)['\"])[^>]*>\s*</script>",
    re.IGNORECASE,
)
RE_CLOSING_SCRIPT = re.compile(r"</script", re.IGNORECASE)


def is_external_url(url: str) -> bool:
    lower = url.strip().lower()
    return lower.startswith(("http://", "https://", "//", "data:"))


def compute_rel_href(html_path: Path, asset_path: Path) -> str:
    return Path(os.path.relpath(asset_path.resolve(), html_path.resolve().parent)).as_posix()


def escape_inline_js(js_text: str) -> str:
    return RE_CLOSING_SCRIPT.sub(r"<\/script", js_text)


def replace_stylesheet_link(html_text: str, href: str, css_text: str) -> str:
    pattern = re.compile(
        r"<link\b[^>]*\brel\s*=\s*['\"]stylesheet['\"][^>]*\bhref\s*=\s*['\"]"
        + re.escape(href)
        + r"['\"][^>]*/?>",
        re.IGNORECASE,
    )
    style_tag = f"<style>\n{css_text}\n</style>"
    updated, count = pattern.subn(lambda _m: style_tag, html_text, count=1)
    if count == 0:
        raise ValueError(f"HTML template missing stylesheet link for '{href}'")
    return updated


def replace_script_tag(html_text: str, href: str, js_text: str) -> str:
    pattern = re.compile(
        r"<script\b[^>]*\bsrc\s*=\s*['\"]"
        + re.escape(href)
        + r"['\"][^>]*>\s*</script>",
        re.IGNORECASE,
    )
    script_tag = f"<script>\n{escape_inline_js(js_text)}\n</script>"
    updated, count = pattern.subn(lambda _m: script_tag, html_text, count=1)
    if count == 0:
        raise ValueError(f"HTML template missing script tag for '{href}'")
    return updated


def verify_no_uninlined_local_assets(html_text: str) -> None:
    for match in RE_LOCAL_LINK_STYLESHEET.finditer(html_text):
        href = match.group(1)
        if not is_external_url(href):
            raise ValueError(f"Uninlined local stylesheet link remains in output HTML: '{href}'")
    for match in RE_LOCAL_SCRIPT_SRC.finditer(html_text):
        src = match.group(1)
        if not is_external_url(src):
            raise ValueError(f"Uninlined local script tag remains in output HTML: '{src}'")


def format_char_array(data: bytes, per_line: int = 16) -> str:
    lines: list[str] = []
    for i in range(0, len(data), per_line):
        chunk = data[i : i + per_line]
        items = ", ".join(f"static_cast<char>(0x{b:02x}u)" for b in chunk)
        lines.append(f"    {items},")
    return "\n".join(lines)


def format_uchar_array(data: bytes, per_line: int = 16) -> str:
    lines: list[str] = []
    for i in range(0, len(data), per_line):
        chunk = data[i : i + per_line]
        items = ", ".join(f"0x{b:02x}u" for b in chunk)
        lines.append(f"    {items},")
    return "\n".join(lines)


def inline_assets(
    html_text: str,
    css_text: str,
    js_text: str,
    vendor_css: list[tuple[str, str]] | None = None,
    vendor_js: list[tuple[str, str]] | None = None,
    vendor_licenses: list[tuple[str, str]] | None = None,
) -> str:
    for href, content in vendor_css or []:
        html_text = replace_stylesheet_link(html_text, href, content)

    for href, content in vendor_js or []:
        html_text = replace_script_tag(html_text, href, content)

    css_tag = f"<style>\n{css_text}\n</style>"
    js_tag = f"<script>\n{escape_inline_js(js_text)}\n</script>"

    if '<link rel="stylesheet" href="styles.css">' in html_text:
        html_text = html_text.replace('<link rel="stylesheet" href="styles.css">', css_tag, 1)
    elif "/*__INLINE_CSS__*/" in html_text:
        html_text = html_text.replace("/*__INLINE_CSS__*/", css_text, 1)
    else:
        raise ValueError("HTML template missing stylesheet link or /*__INLINE_CSS__*/ placeholder")

    if '<script src="app.js"></script>' in html_text:
        html_text = html_text.replace('<script src="app.js"></script>', js_tag, 1)
    elif "/*__INLINE_JS__*/" in html_text:
        html_text = html_text.replace("/*__INLINE_JS__*/", escape_inline_js(js_text), 1)
    else:
        raise ValueError("HTML template missing script tag or /*__INLINE_JS__*/ placeholder")

    verify_no_uninlined_local_assets(html_text)
    if vendor_licenses:
        blocks = []
        for rel_path, text in vendor_licenses:
            safe_text = text.strip().replace("--", "- -")
            blocks.append(f"<!-- Third-party license: {rel_path}\n{safe_text}\n-->")
        license_comment = "\n".join(blocks) + "\n"
        if "</body>" in html_text:
            html_text = html_text.replace("</body>", f"{license_comment}</body>", 1)
        else:
            html_text += f"\n{license_comment}"
    return html_text


def generate_header(raw_bytes: bytes, gz_bytes: bytes) -> str:
    raw_body = format_char_array(raw_bytes)
    gz_body = format_uchar_array(gz_bytes)
    return (
        "// Auto-generated by scripts/embed_web_ui.py. Do not edit manually.\n"
        "#pragma once\n"
        "\n"
        "#include <array>\n"
        "#include <cstddef>\n"
        "#include <string_view>\n"
        "\n"
        "namespace nxdrop {\n"
        "\n"
        f"inline constexpr std::array<char, {len(raw_bytes)}> kWebUiHtmlBytes = {{\n"
        f"{raw_body}\n"
        "};\n"
        "\n"
        "inline constexpr std::string_view kWebUiHtml{kWebUiHtmlBytes.data(), kWebUiHtmlBytes.size()};\n"
        "\n"
        f"inline constexpr std::array<unsigned char, {len(gz_bytes)}> kWebUiHtmlGzip = {{\n"
        f"{gz_body}\n"
        "};\n"
        "\n"
        "} // namespace nxdrop\n"
    )


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Embed web UI assets into a C++23 header.")
    parser.add_argument("--html", required=True, type=Path, help="Path to index.html")
    parser.add_argument("--css", required=True, type=Path, help="Path to styles.css")
    parser.add_argument("--js", required=True, type=Path, help="Path to app.js")
    parser.add_argument(
        "--vendor-css",
        action="append",
        default=[],
        type=Path,
        help="Path to a vendored CSS file referenced by index.html (repeatable)",
    )
    parser.add_argument(
        "--vendor-js",
        action="append",
        default=[],
        type=Path,
        help="Path to a vendored JS file referenced by index.html (repeatable)",
    )
    parser.add_argument(
        "--vendor-license",
        action="append",
        default=[],
        type=Path,
        help="Path to a third-party license file to include as a comment in the embedded HTML (repeatable)",
    )
    parser.add_argument("--out", required=True, type=Path, help="Output header path")
    args = parser.parse_args(argv)

    html_text = args.html.read_text(encoding="utf-8")
    css_text = args.css.read_text(encoding="utf-8")
    js_text = args.js.read_text(encoding="utf-8")

    vendor_css = [(compute_rel_href(args.html, p), p.read_text(encoding="utf-8")) for p in args.vendor_css]
    vendor_js = [(compute_rel_href(args.html, p), p.read_text(encoding="utf-8")) for p in args.vendor_js]
    vendor_licenses = [(compute_rel_href(args.html, p), p.read_text(encoding="utf-8")) for p in args.vendor_license]

    combined = inline_assets(
        html_text,
        css_text,
        js_text,
        vendor_css=vendor_css,
        vendor_js=vendor_js,
        vendor_licenses=vendor_licenses,
    )
    raw_bytes = combined.encode("utf-8")
    gz_bytes = gzip.compress(raw_bytes, compresslevel=9, mtime=0)

    header = generate_header(raw_bytes, gz_bytes)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    if args.out.exists() and args.out.read_text(encoding="utf-8") == header:
        return 0
    args.out.write_text(header, encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
