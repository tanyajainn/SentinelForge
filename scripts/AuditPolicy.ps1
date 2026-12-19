[CmdletBinding(SupportsShouldProcess,ConfirmImpact='High')]
param([ValidateSet('Inspect','Enable','Restore')][string]$Mode='Inspect',[string]$Backup)
$ErrorActionPreference='Stop'
function Invoke-AuditPolicyCommand([string[]]$Arguments) {
    & "$env:SystemRoot\System32\auditpol.exe" @Arguments
    if ($LASTEXITCODE -ne 0) {throw 'Audit policy operation failed'}
}
# Locale-independent subcategory IDs for Logon and Process Creation.
$logon='{0CCE9215-69AE-11D9-BED3-505054503030}'
$process='{0CCE922B-69AE-11D9-BED3-505054503030}'
if ($Mode -eq 'Inspect') { Invoke-AuditPolicyCommand @('/get','/category:*'); return }
if (!$Backup) {throw 'Specify a protected absolute backup file path'}
if ($Mode -eq 'Enable') {
    if (Test-Path -LiteralPath $Backup) {throw 'Choose an unused backup name'}
    if ($PSCmdlet.ShouldProcess('Local audit policy','Back up then enable Logon success/failure and Process Creation success')) {
        Invoke-AuditPolicyCommand @('/backup',"/file:$Backup")
        Invoke-AuditPolicyCommand @('/set',"/subcategory:$logon",'/success:enable','/failure:enable')
        Invoke-AuditPolicyCommand @('/set',"/subcategory:$process",'/success:enable')
    }
} elseif ($PSCmdlet.ShouldProcess('Entire local audit policy','Restore reviewed backup')) {
    Invoke-AuditPolicyCommand @('/restore',"/file:$Backup")
}
