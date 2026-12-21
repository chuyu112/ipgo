#!/bin/bash
set -euo pipefail
shopt -s nullglob

cd "$(dirname "$0")/.."
project_dir="$PWD"
python="$project_dir/.venv/bin/python"
browser_cache="$project_dir/.venv/ipgo-browsers"
app_name="ipgo"
app_version="1.2.32"
image_name="$app_name-$app_version-arm64.dmg"
temporary="$(mktemp -d "${TMPDIR:-/tmp}/ipgo-build.XXXXXX")"
trap 'rm -rf "$temporary"' EXIT
export PYINSTALLER_CONFIG_DIR="$temporary/pyinstaller"

if ! "$python" -m PyInstaller --version >/dev/null 2>&1; then
    printf '%s\n' '请先在项目 Python 环境安装 PyInstaller。' >&2
    exit 1
fi

"$python" -m PyInstaller --noconfirm --onedir --target-arch arm64 --name ip-auditor-server \
    --distpath "$temporary/dist" --workpath "$temporary/work" --specpath "$temporary" \
    --collect-all playwright --collect-submodules uvicorn --collect-data certifi \
    matrix_ip_auditor.py

image_contents="$temporary/image"
app="$image_contents/$app_name.app"
contents="$app/Contents"
mkdir -p "$contents/MacOS" "$contents/Resources"
mv "$temporary/dist/ip-auditor-server" "$contents/Resources/backend"
PLAYWRIGHT_BROWSERS_PATH="$browser_cache" "$python" -m playwright install chromium --only-shell --no-progress
for prefix in chromium_headless_shell ffmpeg; do
    matches=("$browser_cache"/"$prefix"-*)
    if [ "${#matches[@]}" -gt 0 ]; then
        latest="${matches[${#matches[@]}-1]}"
        ditto "$latest" "$contents/Resources/browsers/$(basename "$latest")"
    fi
done
icon_entry=""
if [ -f "$project_dir/assets/ipgo-logo.png" ]; then
    iconset="$temporary/ipgo.iconset"
    mkdir -p "$iconset"
    for size in 16 32 128 256 512; do
        sips -z "$size" "$size" "$project_dir/assets/ipgo-logo.png" --out "$iconset/icon_${size}x${size}.png" >/dev/null
        double=$((size * 2))
        sips -z "$double" "$double" "$project_dir/assets/ipgo-logo.png" --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
    done
    iconutil -c icns "$iconset" -o "$contents/Resources/ipgo.icns"
    icon_entry="    <key>CFBundleIconFile</key><string>ipgo</string>"
fi
xcrun swiftc -O -swift-version 5 -module-cache-path "$temporary/swift-cache" -target arm64-apple-macos14.0 macos/Launcher.swift -o "$contents/MacOS/ipgo"
cat > "$contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key><string>zh-Hans</string>
    <key>CFBundleExecutable</key><string>ipgo</string>
    <key>CFBundleIdentifier</key><string>local.ipgo.auditor</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>CFBundleName</key><string>$app_name</string>
    <key>CFBundleDisplayName</key><string>$app_name</string>
${icon_entry}
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>$app_version</string>
    <key>CFBundleVersion</key><string>35</string>
    <key>LSMinimumSystemVersion</key><string>14.0</string>
    <key>NSHighResolutionCapable</key><true/>
    <key>NSAppTransportSecurity</key><dict><key>NSAllowsLocalNetworking</key><true/></dict>
    <key>NSAppleEventsUsageDescription</key><string>打开 Ping0 查询页并读取页面显示的 IP 检测结果。</string>
</dict>
</plist>
PLIST

plutil -lint "$contents/Info.plist"
codesign --force --sign - "$app"
codesign --verify --deep --strict "$app"
ln -s /Applications "$image_contents/Applications"
image="$temporary/$image_name"
hdiutil create -format UDZO -fs HFS+ -volname "$app_name" -srcfolder "$image_contents" "$image"
hdiutil verify "$image"

mkdir -p "$project_dir/dist"
target="$project_dir/dist/$app_name.app"
if [ -e "$target" ]; then
    mv "$target" "$temporary/previous.app"
fi
if ! mv "$app" "$target"; then
    if [ -e "$temporary/previous.app" ]; then
        mv "$temporary/previous.app" "$target"
    fi
    exit 1
fi
mv -f "$image" "$project_dir/dist/$image_name"
printf '\n%s\n' "$target" "$project_dir/dist/$image_name"
