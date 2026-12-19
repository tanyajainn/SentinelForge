[Setup]
AppId=SentinelForgeMonitor
AppName=SentinelForge Monitor
AppVersion=2.0.0.4
DefaultDirName={autopf}\SentinelForgeMonitor
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64compatible
ArchitecturesAllowed=x64compatible
DisableProgramGroupPage=yes
UsePreviousAppDir=no
DisableDirPage=yes
OutputDir=..\dist
OutputBaseFilename=SentinelForge-Setup
ChangesEnvironment=yes
CloseApplications=yes

[Files]
Source: "..\dist\SentinelForge.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\SentinelForgeAgent.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "Register.ps1"; DestDir: "{app}"; Flags: ignoreversion

[Code]
procedure RegisterMonitor(Action: String);
var
  ResultCode: Integer;
begin
  if not Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoProfile -NonInteractive -File "' + ExpandConstant('{app}\Register.ps1') + '" -Action ' + Action,
    ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
    RaiseException('Task registration or removal failed. Check task state and script policy.');
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then RegisterMonitor('Install');
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usUninstall then RegisterMonitor('Remove');
end;
