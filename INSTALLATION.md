# Installation

## Requirements

- Windows 10 or 11, x64
- Python 3.12 (recommended; 3.11 or 3.13 may work with compatible wheels)
- Internet access only while installing Python dependencies; normal analysis is offline
- About 1 GB free disk space for Python environment and build tools

## Install from source

Open PowerShell in the extracted project directory:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\scripts\setup.ps1
.\scripts\run.ps1
```

The setup script creates `.venv` and installs the pinned-compatible dependencies from `pyproject.toml`. It tries Python 3.12 first, then the available Python launcher version.

At first launch, create the initial administrator account. Passwords are stored as Argon2id hashes. Keep the database backup in a user-controlled secure location; the app cannot protect it from someone who can directly read local files as the same Windows user or administrator.

## Manual setup

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
python main.py
```

## Data and uninstall

The database and logs reside in the user-specific application data path reported by the About page (normally `%LOCALAPPDATA%\PermissionGuard\PermissionGuard`). Uninstalling application files should not remove this data directory. Back it up manually before removing it.

## Build on Windows

Run `.\scripts\build.ps1`, then use Inno Setup Compiler with `packaging/installer.iss`. Packaging must be run on Windows. Review the packaged data paths and test first launch before distributing; the build is configuration only until verified on the target machine.
