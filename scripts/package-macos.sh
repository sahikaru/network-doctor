#!/usr/bin/env bash
set -euo pipefail

# Package the compiled Rust desktop binary into a macOS .app bundle, .zip, and .dmg.

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_NAME="Network Doctor"
BIN_NAME="network-doctor"
TARGET=""
VERSION=""
BUNDLE_VERSION=""
BUILD_NUMBER="1"
BINARY_PATH=""
OUT_DIR="${ROOT_DIR}/dist"

usage() {
  cat <<'EOF'
Usage: package-macos.sh --target <triple> --version <label> [options]

Options:
  --target <triple>          Rust target triple (aarch64-apple-darwin or x86_64-apple-darwin)
  --version <label>          Artifact version label (e.g. 0.1.0 or nightly)
  --bundle-version <semver>  CFBundleShortVersionString (defaults to --version)
  --build-number <number>    CFBundleVersion integer/string (default: 1)
  --binary <path>            Path to compiled binary (default: desktop/target/<target>/release/network-doctor)
  --out-dir <path>           Output directory for .dmg and .zip (default: dist)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target)
      TARGET="$2"
      shift 2
      ;;
    --version)
      VERSION="$2"
      shift 2
      ;;
    --bundle-version)
      BUNDLE_VERSION="$2"
      shift 2
      ;;
    --build-number)
      BUILD_NUMBER="$2"
      shift 2
      ;;
    --binary)
      BINARY_PATH="$2"
      shift 2
      ;;
    --out-dir)
      OUT_DIR="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage
      exit 1
      ;;
  esac
done

if [[ -z "$TARGET" || -z "$VERSION" ]]; then
  echo "Error: --target and --version are required." >&2
  usage
  exit 1
fi

if [[ -z "$BUNDLE_VERSION" ]]; then
  BUNDLE_VERSION="$VERSION"
fi

case "$TARGET" in
  aarch64-apple-darwin)
    ARCH_LABEL="arm64"
    ;;
  x86_64-apple-darwin)
    ARCH_LABEL="x86_64"
    ;;
  *)
    echo "Error: unsupported macOS target '$TARGET'." >&2
    exit 1
    ;;
esac

if [[ -z "$BINARY_PATH" ]]; then
  BINARY_PATH="${ROOT_DIR}/desktop/target/${TARGET}/release/${BIN_NAME}"
fi

if [[ ! -f "$BINARY_PATH" ]]; then
  echo "Error: binary not found at '${BINARY_PATH}'." >&2
  exit 1
fi

mkdir -p "$OUT_DIR"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/network-doctor-pkg.XXXXXX")"
trap 'rm -rf "$WORK_DIR"' EXIT

APP_DIR="${WORK_DIR}/${APP_NAME}.app"
CONTENTS_DIR="${APP_DIR}/Contents"
MACOS_DIR="${CONTENTS_DIR}/MacOS"
RESOURCES_DIR="${CONTENTS_DIR}/Resources"

mkdir -p "$MACOS_DIR" "$RESOURCES_DIR"

# 1. Copy executable
cp "$BINARY_PATH" "${MACOS_DIR}/${BIN_NAME}"
chmod 755 "${MACOS_DIR}/${BIN_NAME}"

# 2. Render Info.plist
PLIST_TEMPLATE="${ROOT_DIR}/desktop/packaging/macos/Info.plist.template"
sed \
  -e "s/__VERSION__/${BUNDLE_VERSION}/g" \
  -e "s/__BUILD_NUMBER__/${BUILD_NUMBER}/g" \
  "$PLIST_TEMPLATE" > "${CONTENTS_DIR}/Info.plist"

# 3. Generate macOS .icns app icon
python3 "${ROOT_DIR}/desktop/packaging/macos/generate-icon.py" "${RESOURCES_DIR}/AppIcon.icns"

# 4. Sign the .app bundle (uses APPLE_SIGNING_IDENTITY if configured, otherwise ad-hoc)
SIGN_IDENTITY="${APPLE_SIGNING_IDENTITY:--}"
if [[ "$SIGN_IDENTITY" == "-" ]]; then
  codesign --force --deep --sign - "$APP_DIR"
else
  codesign --force --deep --options runtime --timestamp --sign "$SIGN_IDENTITY" "$APP_DIR"
fi

# 5. Archive .zip preserving macOS bundle metadata
ARTIFACT_BASE="Network-Doctor-${VERSION}-macos-${ARCH_LABEL}"
ZIP_PATH="${OUT_DIR}/${ARTIFACT_BASE}.zip"
rm -f "$ZIP_PATH"
ditto -c -k --sequesterRsrc --keepParent "$APP_DIR" "$ZIP_PATH"

# 6. Build drag-to-Applications .dmg
DMG_STAGE="${WORK_DIR}/dmg-stage"
mkdir -p "$DMG_STAGE"
cp -R "$APP_DIR" "$DMG_STAGE/"
ln -s /Applications "${DMG_STAGE}/Applications"

DMG_PATH="${OUT_DIR}/${ARTIFACT_BASE}.dmg"
rm -f "$DMG_PATH"
hdiutil create \
  -volname "$APP_NAME" \
  -srcfolder "$DMG_STAGE" \
  -ov \
  -format UDZO \
  "$DMG_PATH" >/dev/null

echo "Created macOS artifacts:"
echo "  - ${DMG_PATH}"
echo "  - ${ZIP_PATH}"
