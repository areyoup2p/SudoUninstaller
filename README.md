# SudoUninstaller

Windows desktop uninstaller helper with a simple UI.

Flow: select app -> run normal uninstaller -> scan leftovers -> delete selected leftovers.

## What it does

- Uses a desktop GUI (not terminal)
- Shows installed apps and lets you select one
- Runs the app's native uninstall command when available
- Performs deep leftover scan across common system and user locations
- Lists candidates and deletes only checked entries
- Requires typing `DELETE` before delete action

## Safety rules

- Never deletes root system folders such as:
	- `C:\Windows`
	- `C:\Program Files`
	- `C:\Program Files (x86)`
	- `C:\ProgramData`
	- `C:\Users`
- Deletes only candidate paths that are under allowed roots and match selected app tokens
- Removal is per item (file/folder/registry/task/service/rule), based on user-selected rows

## Coverage

The scanner targets the common locations requested: Program Files, ProgramData, user AppData (Local/LocalLow/Roaming), temp folders, Documents/Downloads/Saved Games, startup paths, registry hives for app data/run/services, scheduled tasks, firewall rules, package manager data (Chocolatey/WinGet/Scoop), browser profile paths, and common log locations.

No tool can guarantee 100% removal of every trace for every app. This app performs broad cleanup while keeping safeguards to avoid deleting Windows/system roots.

## Setup

1. Open PowerShell in this folder.
2. Create a virtual environment with Python 3.13:

```powershell
py -3.13 -m venv .venv
```

3. Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

4. Install dependencies:

```powershell
pip install -r requirements.txt
```

## Run

```powershell
python SudoUninstaller.py
```

Run as Administrator for full deletion support.

## Build executable

```powershell
pip install pyinstaller
pyinstaller --noconfirm --clean --onefile --windowed --name SudoUninstaller --icon .\assets\sudouninstaller.ico .\SudoUninstaller.py
```

Output file:

- `dist\SudoUninstaller.exe`

## Files

- `SudoUninstaller.py` - desktop application
- `assets\sudouninstaller.ico` - app icon
- `requirements.txt` - Python dependencies
