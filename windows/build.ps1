param([string]$Python = "py")

$ErrorActionPreference = "Stop"
& $Python -m pip install -r requirements.txt
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& $Python -m PyInstaller --noconfirm --windowed --name BridgeApp --collect-all kivy main.py
exit $LASTEXITCODE
