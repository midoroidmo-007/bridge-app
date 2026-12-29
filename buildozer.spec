[app]
title = Bridge App
package.name = bridgeapp
package.domain = org.bridgeapp
source.dir = .
source.include_exts = py,png,jpg,kv,atlas,json,md,txt
version = 1.0.0
requirements = python3,kivy,Pillow,psutil
orientation = portrait
fullscreen = 0
android.permissions = INTERNET,ACCESS_NETWORK_STATE,ACCESS_WIFI_STATE,FOREGROUND_SERVICE,POST_NOTIFICATIONS
android.api = 35
android.minapi = 26
android.ndk = 26b
android.archs = arm64-v8a

[buildozer]
log_level = 2
warn_on_root = 1
