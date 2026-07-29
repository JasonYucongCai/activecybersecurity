Write-Host "=== SCHEDULED TASKS - UNUSUAL ===" -ForegroundColor Cyan
$tasks = Get-ScheduledTask | Where-Object { $_.State -ne "Disabled" }
Write-Host "Total enabled tasks: $($tasks.Count)"

$known = @(
    'update','sync','monitor','helper','service','agent','launcher','startup',
    'onedrive','edge','chrome','firefox','google','microsoft','windows','office',
    'adobe','nvidia','intel','amd','razer','kaspersky','realtek','dell','hp',
    'lenovo','logitech','corsair','creative','java','python','node','git','docker',
    'npm','conda','anacon','code','visual','studio','jetbrain','pycharm','eclipse',
    'opera','brave','slack','teams','discord','zoom','steam','epic','spotify',
    'vlc','winrar','7zip','notepad','cpu','gpu','vpn','cloud','dropbox',
    'tresorit','qbittorrent','user_feed','synchronization','cleanup','optimize',
    'maintenance','defrag','disk','diagnostic','telemetry','experience','winsat',
    'speech','texttospeech','mobsync','settingsync','cortana','xbox','gamebar',
    'winget','store','appx','deployment','registration','licensing','sih',
    'notification','pushnotify','location','wifi','bluetooth','print','printer',
    'scan','fax','bitlocker','encrypt','tpm','secure','credential','password',
    'biometric','fingerprint','hello','pin','certificate','root','trust',
    'time','timezone','ntp','w32time','cache','prefetch','temp','tmp','log',
    'crash','dump','wer','error','report','feedback','ceip','sqm','telemetry',
    'defrag','chkdsk','sfc','dism','servicing','component','cleanmgr',
    'restore','recovery','reset','refresh','backup','filehistory','shadow',
    'volume','snapshot','vss','search','index','crawl','gather','protocol',
    'mapi','exchange','outlook','mail','calendar','contact','people','skype',
    'family','parental','child','account','signin','lock','screen','wallpaper',
    'theme','personalization','color','display','resolution','dpi','scale',
    'power','battery','energy','sleep','hibernate','idle','away','presence',
    'sensor','accelerometer','gyro','compass','light','proximity',
    'hyperv','virtual','vm','wsl','subsystem','linux','android','container',
    'sandbox','defender','antivirus','antimalware','security','protection',
    'firewall','mp','msmpeng','mssense','sense','atp','mde','defend',
    'policy','group','gpo','gpupdate','compliance','configuration','baseline',
    'drivers','driver','pnputil','devicemanagement','enrollment','mdm','intune',
    'update','wu','wua','usoclient','musm','orchestrator','sih','oss'
)

$suspicious = @()
foreach ($t in $tasks) {
    $hay = ($t.Description + " " + $t.TaskName + " " + $t.TaskPath).ToLower()
    $found = $false
    foreach ($k in $known) {
        if ($hay.Contains($k)) { $found = $true; break }
    }
    if (-not $found) { $suspicious += $t }
}

Write-Host "Unusual tasks: $($suspicious.Count)"
if ($suspicious.Count -gt 0) {
    $suspicious | Select-Object TaskName, TaskPath, State, Description | Format-List
} else {
    Write-Host "No unusual tasks found." -ForegroundColor Green
}
