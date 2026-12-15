bash -c '
set -e
SRC_SCRIPT="/home/klk/nmapScan2.py"
REPO_DIR="/home/klk/DeepPyMap"
GITHUB_USER="ronito741"
REPO_NAME="DeepPyMap"
TAG_VER="v9.8.0"

if [ ! -f "$SRC_SCRIPT" ]; then
    echo "[!] Error: $SRC_SCRIPT not found!"
    exit 1
fi

echo "[1/4] Building /home/klk/DeepPyMap repository files..."
rm -rf "$REPO_DIR"
mkdir -p "$REPO_DIR/.github/workflows"
cp "$SRC_SCRIPT" "$REPO_DIR/nmapScan2.py"

cat << "EOF" > "$REPO_DIR/requirements.txt"
# DeepPyMap uses Python 3.10+ standard library + tkinter (zero pip dependencies required)
# Optional: uncomment below if adding Scapy packet capture modules later
# scapy>=2.5.0
EOF

cat << "EOF" > "$REPO_DIR/.gitignore"
__pycache__/
*.py[cod]
*.bak*
*.pcap
*.html
*.json
*.csv
build/
dist/
*.spec
.venv/
venv/
.DS_Store
EOF

cat << "EOF" > "$REPO_DIR/LICENSE"
MIT License

Copyright (c) 2026 Ronni Urena (ronito741)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
EOF

cat << "EOF" > "$REPO_DIR/install.sh"
#!/usr/bin/env bash
set -e
echo "[*] Installing DeepPyMap system dependencies (nmap & python3-tk)..."
if command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update && sudo apt-get install -y nmap python3-tk
elif command -v dnf >/dev/null 2>&1; then
    sudo dnf install -y nmap python3-tkinter
elif command -v pacman >/dev/null 2>&1; then
    sudo pacman -Sy --noconfirm nmap tk
fi

INSTALL_DIR="/opt/DeepPyMap"
sudo mkdir -p "$INSTALL_DIR"
sudo cp nmapScan2.py "$INSTALL_DIR/nmapScan2.py"
sudo tee /usr/local/bin/deeppymap >/dev/null << "BIN"
#!/usr/bin/env bash
exec python3 /opt/DeepPyMap/nmapScan2.py "$@"
BIN
sudo chmod +x /usr/local/bin/deeppymap
echo "[+] Installed! Run '\''sudo deeppymap'\'' from anywhere to launch."
EOF
chmod +x "$REPO_DIR/install.sh"

cat << "EOF" > "$REPO_DIR/.github/workflows/build-release.yml"
name: Build & Publish Cross-Platform Releases

on:
  push:
    tags:
      - "v*"
  workflow_dispatch:

permissions:
  contents: write

jobs:
  build:
    strategy:
      matrix:
        include:
          - os: ubuntu-latest
            artifact_name: DeepPyMap-Linux-x86_64
            bin_name: DeepPyMap-Linux-x86_64
          - os: windows-latest
            artifact_name: DeepPyMap-Windows-x64.exe
            bin_name: DeepPyMap-Windows-x64
    runs-on: ${{ matrix.os }}
    steps:
      - uses: actions/checkout@v4
      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.11"
      - name: Install Linux Tk dependencies
        if: runner.os == '\''Linux'\''
        run: sudo apt-get update && sudo apt-get install -y python3-tk
      - name: Install PyInstaller
        run: pip install pyinstaller
      - name: Build Standalone Executable
        run: pyinstaller --onefile --windowed --name ${{ matrix.bin_name }} nmapScan2.py
      - name: Upload Build Artifact
        uses: actions/upload-artifact@v4
        with:
          name: ${{ matrix.artifact_name }}
          path: dist/*
      - name: Attach Executable to GitHub Release
        if: startsWith(github.ref, '\''refs/tags/v'\'')
        uses: softprops/action-gh-release@v2
        with:
          files: dist/*
EOF

cat << "EOF" > "$REPO_DIR/README.md"
# 🛡️ DeepPyMap — Multi-Layer Network Discovery & Security Auditing Workstation

**DeepPyMap** (`nmapScan2.py`) is a standalone Python/Tkinter network reconnaissance, protocol analysis, and security auditing GUI built for security analysts, homelab engineers, and network administrators.

---

## 📦 Download Pre-Built Binaries (No Python Required)

Download standalone executables directly from the **[Releases](https://github.com/ronito741/DeepPyMap/releases)** page:
- **Linux (`DeepPyMap-Linux-x86_64`)**: `chmod +x DeepPyMap-Linux-x86_64 && sudo ./DeepPyMap-Linux-x86_64`
- **Windows (`DeepPyMap-Windows-x64.exe`)**: Right-click → **Run as Administrator**

---

## 🚀 Quick Install from Source (Linux / Kali / Ubuntu)

```bash
git clone [https://github.com/ronito741/DeepPyMap.git](https://github.com/ronito741/DeepPyMap.git)
cd DeepPyMap
./install.sh
sudo deeppymap
