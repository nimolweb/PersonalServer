[Setup]
AppId=nimolweb.PersonalServer
AppName=Personal Server
AppVersion=1.0.0
DefaultDirName={localappdata}\Programs\PersonalServer
DefaultGroupName=Personal Server
PrivilegesRequired=lowest
MinVersion=10.0
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\artifacts
OutputBaseFilename=PersonalServer-v1.0.0-Windows-x64-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\PersonalServer.exe
[Files]
Source: "..\dist\PersonalServer\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
[Icons]
Name: "{group}\Personal Server"; Filename: "{app}\PersonalServer.exe"
[Run]
Filename: "{app}\PersonalServer.exe"; Description: "Launch Personal Server"; Flags: nowait postinstall skipifsilent
