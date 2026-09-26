#!/bin/zsh
# Kullanım: ./build.sh          -> dist/RAMci.app
#           ./build.sh install  -> ayrıca /Applications içine kopyalar
set -e
cd "$(dirname "$0")"
APP="dist/RAMci.app"
rm -rf dist build
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" build
cp RAMci.swift build/
swiftc -O build/RAMci.swift -o "$APP/Contents/MacOS/RAMci" \
	-framework Cocoa -framework Carbon -framework IOKit -framework ServiceManagement -framework UserNotifications
cp Info.plist "$APP/Contents/Info.plist"
[[ -f AppIcon.icns ]] || swift Icon.swift
cp AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"
codesign --force --sign - "$APP" >/dev/null
if [[ "$1" == "install" ]]; then
	osascript -e 'tell application id "com.gurayyilmaz.ramci" to quit' 2>/dev/null || true
	rm -rf /Applications/RAMci.app
	cp -R "$APP" /Applications/
	open /Applications/RAMci.app
	echo "Yüklendi: /Applications/RAMci.app"
fi
echo "Hazır: $APP"
