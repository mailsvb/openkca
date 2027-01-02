#!/bin/sh
# Builds the desktop app for this Mac: OpenKCA.app in the current folder, or
# in the one given as the second argument. It needs Go and the command line
# tools of Xcode (xcode-select --install).
#
#   packaging/desktop/macos.sh [VERSION [FOLDER]]
#
# The signature is made without a certificate ("ad hoc"): this Mac opens the
# app as it is, any other asks its user to allow it in the system settings.
set -eu
version=${1:-0.0.0}
app=${2:-.}/OpenKCA.app
here=$(cd "$(dirname "$0")" && pwd)

# the oldest macOS that Go and the pages support
export MACOSX_DEPLOYMENT_TARGET=14.0
export CGO_ENABLED=1
export CGO_CFLAGS="-mmacosx-version-min=$MACOSX_DEPLOYMENT_TARGET"
export CGO_LDFLAGS="-mmacosx-version-min=$MACOSX_DEPLOYMENT_TARGET"

rm -rf "$app"
mkdir -p "$app/Contents/MacOS"
app=$(cd "$app" && pwd)
sed -e "s/@VERSION@/$version/g; s/@MACOS@/$MACOSX_DEPLOYMENT_TARGET/" "$here/Info.plist" > "$app/Contents/Info.plist"
(cd "$here/../.." && go build -tags production -trimpath \
  -ldflags "-s -w -X main.version=$version" -o "$app/Contents/MacOS/OpenKCA" ./cmd/openkca-desktop)
codesign --force --sign - "$app"
echo "$app"
