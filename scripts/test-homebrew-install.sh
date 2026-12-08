#!/usr/bin/env bash
set -euo pipefail

version="${1:?usage: test-homebrew-install.sh VERSION RELEASE_DIRECTORY}"
release_dir="${2:?usage: test-homebrew-install.sh VERSION RELEASE_DIRECTORY}"
case "$(uname -m)" in
  arm64) architecture=arm64 ;;
  x86_64) architecture=x86_64 ;;
  *) echo "Unsupported macOS architecture" >&2; exit 1 ;;
esac
if [[ "$(uname -s)" != Darwin ]]; then
  echo "Homebrew package validation requires macOS" >&2
  exit 1
fi

export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 HOMEBREW_NO_ANALYTICS=1
tap=mkcert-test/release
formula="$tap/mkcert-0disoft"
if [[ -e "$(brew --cellar)/mkcert-0disoft" ]] || brew tap | grep -Fxq "$tap"; then
  echo "Use a disposable Homebrew environment without the fork package or test tap" >&2
  exit 1
fi

work="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/mkcert-homebrew.XXXXXX")"
tap_added=0
cleanup() {
  if [[ "$tap_added" == 1 ]]; then
    if [[ -e "$(brew --cellar)/mkcert-0disoft" ]]; then
      brew uninstall --force --formula "$formula"
    fi
    brew untap "$tap"
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT

python3 scripts/render-homebrew-formula.py "$version" "$release_dir" --local > "$work/candidate.rb"
source="$work/tap"
mkdir -p "$source/Formula"
cp Formula/mkcert-0disoft.rb "$source/Formula/"
git -C "$source" init -q
git -C "$source" add -- Formula/mkcert-0disoft.rb
git -C "$source" -c user.name='mkcert release test' -c user.email='mkcert-test@example.test' commit -qm 'Install the published formula'
brew tap "$tap" "$source"
tap_added=1

export CAROOT="$work/caroot" TRUST_STORES=none
brew install --formula "$formula"
binary="$(brew --prefix)/bin/mkcert-0disoft"
previous="$("$binary" -version)"
brew test "$formula"
test "$(/usr/bin/lipo -archs "$binary")" = "$architecture"
test ! -e "$CAROOT"
"$binary" -ecdsa -cert-file "$work/localhost.pem" -key-file "$work/localhost-key.pem" localhost
cp "$CAROOT/rootCA.pem" "$work/root-before.pem"
cp "$CAROOT/rootCA-key.pem" "$work/root-key-before.pem"

cp "$work/candidate.rb" "$(brew --repository "$tap")/Formula/mkcert-0disoft.rb"
if python3 - "$previous" "$version" <<'PY'
import sys

previous, candidate = (tuple(int(part) for part in tag[1:].split(".")) for tag in sys.argv[1:])
raise SystemExit(previous >= candidate)
PY
then
  brew upgrade --formula "$formula"
else
  brew reinstall --formula "$formula"
fi

test "$("$binary" -version)" = "$version"
test "$(/usr/bin/lipo -archs "$binary")" = "$architecture"
test "$("$binary" -CAROOT)" = "$CAROOT"
cmp "$work/root-before.pem" "$CAROOT/rootCA.pem"
cmp "$work/root-key-before.pem" "$CAROOT/rootCA-key.pem"
"$binary" -ensure -json -ecdsa -cert-file "$work/localhost.pem" -key-file "$work/localhost-key.pem" localhost > "$work/ensure.json"
python3 - "$work/ensure.json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as report:
    if json.load(report)["action"] != "reused":
        raise SystemExit("upgrading the formula should preserve a valid project certificate")
PY
brew test "$formula"

brew uninstall --force --formula "$formula"
export CAROOT="$work/clean-caroot"
brew install --formula "$formula"
test "$("$binary" -version)" = "$version"
test "$(/usr/bin/lipo -archs "$binary")" = "$architecture"
brew test "$formula"
test ! -e "$CAROOT"
