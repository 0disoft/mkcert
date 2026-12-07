#!/usr/bin/env bash
set -euo pipefail

version="${1:?usage: build-release.sh VERSION NEW_OUTPUT_DIRECTORY}"
out="${2:?usage: build-release.sh VERSION NEW_OUTPUT_DIRECTORY}"
if [[ ! "$version" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "Invalid release version: $version" >&2
  exit 1
fi

mkdir -- "$out"
assets=()
for target in linux/amd64 linux/arm linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do
  os="${target%/*}"
  arch="${target#*/}"
  asset="mkcert-$version-$os-$arch"
  if [[ "$os" == windows ]]; then
    asset+=".exe"
  fi
  GOOS="$os" GOARCH="$arch" GOARM=6 CGO_ENABLED=0 \
    go build -mod=readonly -trimpath -ldflags "-X main.Version=$version" -o "$out/$asset" .
  assets+=("$asset")
done

host="$(go env GOHOSTOS)-$(go env GOHOSTARCH)"
host_asset="$out/mkcert-$version-$host"
if [[ "$host" == windows-* ]]; then
  host_asset+=".exe"
fi
if [[ ! -f "$host_asset" ]]; then
  echo "The build host $host cannot run a release artifact for verification." >&2
  exit 1
fi
if [[ "$("$host_asset" -version)" != "$version" ]]; then
  echo "Unexpected version output for $host" >&2
  exit 1
fi

(
  cd "$out"
  sha256sum "${assets[@]}" > SHA256SUMS
  sha256sum -c SHA256SUMS
)
