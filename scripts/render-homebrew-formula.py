#!/usr/bin/env python3
"""Render the fork formula from checksum-verified macOS release assets."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path


REPOSITORY = "0disoft/mkcert"


def download_published_assets(tag: str, release_dir: Path, names: tuple[str, ...], manifest_digest: str) -> None:
    release = json.loads(subprocess.check_output(["gh", "api", f"repos/{REPOSITORY}/releases/tags/{tag}"], text=True))
    if release["tag_name"] != tag or release["draft"] or release["prerelease"] or not release["published_at"]:
        raise ValueError(f"expected a published stable release for {tag}")

    digests = {}
    command = ["gh", "release", "download", tag, "--repo", REPOSITORY, "--dir", str(release_dir)]
    for name in names:
        assets = [asset for asset in release["assets"] if asset["name"] == name and asset["state"] == "uploaded"]
        digest = assets[0].get("digest") if len(assets) == 1 else None
        if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
            raise ValueError(f"missing published SHA-256 digest for {name}")
        digests[name] = digest
        command.extend(("--pattern", name))

    if digests["SHA256SUMS"] != manifest_digest:
        raise ValueError("published SHA256SUMS changed after selecting the release")
    release_dir.mkdir()
    subprocess.run(command, stdout=sys.stderr, check=True)
    for name, digest in digests.items():
        actual = hashlib.sha256((release_dir / name).read_bytes()).hexdigest()
        if digest != f"sha256:{actual}":
            raise ValueError(f"{name} does not match its published digest")


def render_formula(tag: str, release_dir: Path, local: bool, manifest_digest: str | None = None) -> str:
    if not re.fullmatch(r"v\d+\.\d+\.\d+", tag, re.ASCII):
        raise ValueError("expected a stable release tag such as v0.21.0")
    assets = {f"mkcert-{tag}-darwin-{arch}": block for arch, block in (("arm64", "arm"), ("amd64", "intel"))}
    if manifest_digest is not None:
        download_published_assets(tag, release_dir, ("SHA256SUMS", *assets), manifest_digest)
    template = Path(__file__).resolve().parents[1] / "Formula" / "mkcert-0disoft.rb"
    formula = replace_once(r'(?m)^  version "[^"]+"$', f'  version "{tag[1:]}"', template.read_text(encoding="utf-8"))
    manifest = (release_dir / "SHA256SUMS").read_text(encoding="ascii").splitlines()
    base_url = release_dir.resolve().as_uri() if local else f"https://github.com/{REPOSITORY}/releases/download/{tag}"
    for asset, block in assets.items():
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
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--local", action="store_true", help="use local asset URLs for a disposable Homebrew test")
    source.add_argument("--published", metavar="SHA256SUMS_DIGEST", help="download and verify assets for this published digest")
    args = parser.parse_args()
    try:
        formula = render_formula(args.tag, args.release_dir, args.local, args.published)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"error: {error}\n")
    print(formula, end="")


if __name__ == "__main__":
    main()
