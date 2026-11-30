#define AppName "PermissionGuard"
#define AppVersion "0.1.0"
[Setup]
AppId={{7D551DD1-949B-4E04-B9E5-8A365A134F51}
AppName={#AppName}
AppVersion={#AppVersion}
DefaultDirName={autopf}\PermissionGuard
DefaultGroupName=PermissionGuard
OutputBaseFilename=PermissionGuard_Setup
PrivilegesRequired=lowest
UninstallDisplayIcon={app}\PermissionGuard.exe
[Files]
Source: "..\dist\PermissionGuard.exe"; DestDir: "{app}"; Flags: ignoreversion
[Icons]
Name: "{group}\PermissionGuard"; Filename: "{app}\PermissionGuard.exe"
Name: "{autodesktop}\PermissionGuard"; Filename: "{app}\PermissionGuard.exe"
