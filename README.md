

<img width="1654" height="1011" alt="Screenshot From 2026-12-14 23-26-37" src="https://github.com/user-attachments/assets/2d61753d-b572-40c2-a8cc-9553e3cf640c" />




🛡️ DeepPyMap — Easy-to-Use Network Scanner & Security Checker

DeepPyMap is a visual network security tool that helps you see every device connected to your Wi-Fi or local network, check what services they are running, and spot common security weak spots—all with a few clicks, no command-line expertise required.

🌟 What Can DeepPyMap Do for You?

🔥 One-Click Full Network Check (Deep Scan All): Don't know where to start? Click one red button and DeepPyMap will automatically find every device on your network and check them all for open doors and security issues.

📡 Find Hidden Devices (LAN Discovery): Discovers computers, phones, smart TVs, security cameras, and smart-home gadgets—even if they try to hide from basic ping scans or randomize their MAC addresses.

🔌 Check Router Port Forwarding (UPnP Port Map): Quickly checks if your home or office router has any open external ports exposing your internal devices to the internet.

🛡️ Plain-English Security Warnings: Instead of confusing raw data, DeepPyMap checks for easy-to-understand risks—like unprotected remote desktops (VNC/RDP), outdated file sharing (SMBv1), anonymous FTP logins, or missing website security headers—and tells you how to fix them.

🗺️ Visual Network Map & History: Draws a map of your network, lets you give devices custom nicknames (like "Living Room TV" or "Mom's iPhone"), and remembers devices even after they go offline.

📄 Printable Reports: Save a clean, easy-to-read HTML report of your scan results with one click.

📦 How to Download & Run (Choose the Easiest Option)

Option 1: Download the App Directly (No Coding or Setup Needed)

If you just want to download and open the program right away:

Go to the Releases Page.

Download the file for your computer:

Windows: Download DeepPyMap-Windows-x64.exe, then right-click it and choose Run as Administrator.

Linux: Download DeepPyMap-Linux-x86_64, open your terminal where you saved it, and run:

chmod +x DeepPyMap-Linux-x86_64
sudo ./DeepPyMap-Linux-x86_64


Option 2: Easy Install on Kali Linux / Ubuntu / Debian

If you are using Linux and want to install it from source:

Open your terminal and copy-paste these commands one line at a time:

git clone https://github.com/ronito741/DeepPyMap.git
cd DeepPyMap
chmod +x install.sh
./install.sh


Launch the app anytime by typing:

sudo deeppymap


💡 Why does it ask for sudo or Administrator?

DeepPyMap sends low-level network packets to find hidden devices and identify their operating systems. Your computer requires Administrator/sudo permission to allow these network checks.

🧭 Quick 3-Step Beginner Walkthrough

Open the App & Click 🔥 Deep Scan All:

At the top of the window, click the red 🔥 Deep Scan All button. DeepPyMap will automatically detect your local network and start looking for connected devices.

Explore Your Devices (4. 📡 LAN Discovery Tab):

Watch as phones, laptops, routers, and smart devices appear in the list with their IP addresses, brands, and device types. Right-click any device to give it a nickname or mark it as Trusted.

Check for Security Issues (3. 🌐 Global Findings Tab):

Click over to the Global Findings tab to see if any device has weak settings or open ports that shouldn't be exposed. Double-click any warning to see more details and how to fix it.

🗂️ What Each Tab Does

Tab

Name

What It Shows You

1

🔌 Ports & Services

Lists the "open doors" (ports) and programs running on a selected device.

2

🛡️ Host Findings

Shows security warnings and fix tips for the single device you are looking at.

3

🌐 Global Findings

Shows all security warnings across your entire network in one place.

4

📡 LAN Discovery

Finds every device on your Wi-Fi/network, checks router port forwards, and shows offline history.

5

🗺️ Topology

Draws a visual diagram of how your router and devices connect together.

6

📊 Baseline Diff

Lets you save a "normal" snapshot of your network so you can spot new or suspicious changes later.

⚖️ Responsible Use Note

Please only use DeepPyMap on your own home network, lab, or networks where you have clear permission from the owner to run security checks.

