#!/usr/bin/env bash
# Sign BorderCheck's Windows files for the Microsoft Store, on the maintainer's Mac (Azure Trusted Signing).
#
#   scripts/windows/sign.sh exe v0.5.33           the release's two exes -> dist/store/bordercheck-0.5.33-windows-{x64,arm64}.exe
#   scripts/windows/sign.sh msi v0.5.33 RUN_ID    that windows-msi run's MSIs -> dist/store/*.msi
#
# exe: downloads the exes of the release, checks them against its SHA256SUMS and that file's signature, then signs
# copies: the release's own files stay as they are, as SHA256SUMS covers them. Each file's signature is read back and
# must be the expected publisher's, with a timestamp. Uploads nothing.
#
# The signing target, token and checks are touchenv's (github.com/ptrinh/touch-env, windows/signing.sh); SIGNING_DIR
# is that folder. The token comes from `az login`.
set -euo pipefail
cd "$(dirname "$0")/../.."
WHAT="${1:-}" TAG="${2:-}" RUN="${3:-}"
[[ "$WHAT" =~ ^(exe|msi)$ && "$TAG" =~ ^v([0-9]+\.[0-9]+\.[0-9]+)$ ]] || { echo "usage: $0 exe|msi vX.Y.Z [RUN_ID]" >&2; exit 2; }
VERSION="${BASH_REMATCH[1]}"
WIN="${SIGNING_DIR:-$HOME/ClaudeCode/tools/touchenv/windows}"
# shellcheck disable=SC1091
. "$WIN/signing.sh"
signing_setup

sign_file() { # as signing.sh's sign, with BorderCheck's name
	[ -n "$TOKEN" ] || TOKEN="$(signing_token)" || { echo "no Azure signing token: run 'az login'" >&2; exit 1; }
	jsign --storetype TRUSTEDSIGNING --keystore "$TOUCHENV_SIGN_ENDPOINT" --storepass "$TOKEN" \
		--alias "$TOUCHENV_SIGN_ACCOUNT/$TOUCHENV_SIGN_PROFILE" \
		--name BorderCheck --url https://github.com/ptrinh/BorderCheck \
		--tsaurl http://timestamp.acs.microsoft.com/ --tsmode RFC3161 "$1" >/dev/null
	verify "$1"
}

OUT=dist/store
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$OUT"
if [ "$WHAT" = exe ]; then
	gh release download "$TAG" -R ptrinh/BorderCheck -p 'bordercheck-*-windows-*.exe' -p 'SHA256SUMS*' -D "$WORK"
	go run . verify "$WORK/SHA256SUMS" "$WORK/SHA256SUMS.sig" "$WORK"/*.exe
	for pair in amd64:x64 arm64:arm64; do
		f="$OUT/bordercheck-$VERSION-windows-${pair#*:}.exe"
		cp "$WORK/bordercheck-$TAG-windows-${pair%:*}.exe" "$f"
		sign_file "$f"
		shasum -a 256 "$f"
	done
else
	[ -n "$RUN" ] || { echo "which windows-msi run?" >&2; exit 2; }
	for arch in x64 arm64; do
		msi="bordercheck-$VERSION-windows-$arch.msi"
		gh run download "$RUN" -R ptrinh/BorderCheck -n "bordercheck-msi-$arch" -D "$WORK/$arch"
		cp "$WORK/$arch/$msi" "$OUT/$msi"
		sign_file "$OUT/$msi"
		shasum -a 256 "$OUT/$msi"
	done
fi
