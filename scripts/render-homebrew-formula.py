#!/usr/bin/env python3
"""Render the fork formula from checksum-verified macOS release assets."""

import argparse
import hashlib
import re
from pathlib import Path


def render_formula(tag: str, release_dir: Path, local: bool) -> str:
    if not re.fullmatch(r"v\d+\.\d+\.\d+", tag, re.ASCII):
        raise ValueError("expected a stable release tag such as v0.21.0")
    template = Path(__file__).resolve().parents[1] / "Formula" / "mkcert-0disoft.rb"
    formula = replace_once(r'(?m)^  version "[^"]+"$', f'  version "{tag[1:]}"', template.read_text(encoding="utf-8"))
    manifest = (release_dir / "SHA256SUMS").read_text(encoding="ascii").splitlines()
    base_url = release_dir.resolve().as_uri() if local else f"https://github.com/0disoft/mkcert/releases/download/{tag}"
    for arch, block in (("arm64", "arm"), ("amd64", "intel")):
        asset = f"mkcert-{tag}-darwin-{arch}"
        pattern = rf"([0-9a-f]{{64}})[ \t]+\*?{re.escape(asset)}"
        matches = [match[1] for line in manifest if (match := re.fullmatch(pattern, line))]
        if len(matches) != 1:
            raise ValueError(f"expected one SHA-256 entry for {asset}")
        actual = hashlib.sha256((release_dir / asset).read_bytes()).hexdigest()
        if actual != matches[0]:
            raise ValueError(f"checksum mismatch for {asset}")
        formula = replace_once(
            rf'(?m)^  on_{block} do\n    url "[^"]+"\n    sha256 "[0-9a-f]{{64}}"\n  end$',
            f'  on_{block} do\n    url "{base_url}/{asset}"\n    sha256 "{actual}"\n  end',
            formula,
        )
    return formula


def replace_once(pattern: str, replacement: str, source: str) -> str:
    result, count = re.subn(pattern, lambda _: replacement, source)
    if count != 1:
        raise ValueError("unexpected formula layout")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tag")
    parser.add_argument("release_dir", type=Path)
    parser.add_argument("--local", action="store_true", help="use local asset URLs for a disposable Homebrew test")
    args = parser.parse_args()
    try:
        formula = render_formula(args.tag, args.release_dir, args.local)
    except (OSError, ValueError) as error:
        parser.exit(1, f"error: {error}\n")
    print(formula, end="")


if __name__ == "__main__":
    main()
