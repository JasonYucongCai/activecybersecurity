/*
   ActiveCyberDefense — Expanded YARA Rules
   
   Production-quality signature rules for detecting suspicious files.
   These rules are more comprehensive than the demo rules in Tier 1/2.
   
   Categories:
   - PowerShell abuse (obfuscation, web downloads, reflection)
   - Credential theft tools (Mimikatz, procdump usage, LSASS access)
   - C2 frameworks (Cobalt Strike, Metasploit, Empire)
   - Persistence mechanisms (scheduled tasks, WMI, registry)
   - Ransomware indicators (encryption APIs, ransom notes)
   - Living-off-the-land binaries (LOLBins)
   - Packed/obfuscated executables
*/

// ─── PowerShell Abuse ────────────────────────────────────────

rule PowerShell_Obfuscation_High {
    meta:
        description = "Detects heavily obfuscated PowerShell (multiple encoding/compression layers)"
        author = "ActiveCyberDefense"
        date = "2026-07-28"
        severity = "high"
        mitre = "T1027, T1059.001"
    strings:
        $enc1 = "FromBase64String" nocase
        $enc2 = "EncodedCommand" nocase
        $enc3 = "[System.Convert]" nocase
        $enc4 = "[System.Text.Encoding]" nocase
        $comp1 = "DeflateStream" nocase
        $comp2 = "GZipStream" nocase
        $comp3 = "MemoryStream" nocase
        $invoke1 = "IEX" nocase
        $invoke2 = "Invoke-Expression" nocase
        $invoke3 = ".[System.Reflection.Assembly]::Load" nocase
    condition:
        (2 of ($enc*)) and (1 of ($invoke*))
        or
        (1 of ($enc*)) and (1 of ($comp*)) and (1 of ($invoke*))
}

rule PowerShell_WebDownload_Cradle {
    meta:
        description = "Detects PowerShell download cradles — common initial access and C2 staging"
        author = "ActiveCyberDefense"
        date = "2026-07-28"
        severity = "high"
        mitre = "T1105, T1059.001"
    strings:
        $wc1 = "Net.WebClient" nocase
        $wc2 = "DownloadString" nocase
        $wc3 = "DownloadFile" nocase
        $wc4 = "DownloadData" nocase
        $wr1 = "Invoke-WebRequest" nocase
        $wr2 = "Invoke-RestMethod" nocase
        $wr3 = "curl " nocase
        $wr4 = "wget " nocase
        $ie1 = "InternetExplorer.Application" nocase
        $ie2 = "Navigate(" nocase
        $xml1 = "New-Object System.Xml.XmlDocument" nocase
        $bit1 = "Start-BitsTransfer" nocase
    condition:
        2 of them
}

rule PowerShell_Reflective_Injection {
    meta:
        description = "Detects reflective DLL/PE injection patterns in PowerShell"
        author = "ActiveCyberDefense"
        date = "2026-07-28"
        severity = "critical"
        mitre = "T1055, T1620"
    strings:
        $ref1 = "Reflection.Assembly" nocase
        $ref2 = "GetMethod" nocase
        $ref3 = "Invoke(" nocase
        $ref4 = "VirtualAlloc" nocase
        $ref5 = "CreateThread" nocase
        $ref6 = "WriteProcessMemory" nocase
        $ref7 = "Marshal.Copy" nocase
        $ref8 = "GetDelegateForFunctionPointer" nocase
    condition:
        3 of them
}

// ─── Credential Theft ────────────────────────────────────────

rule CredentialDumping_Tools {
    meta:
        description = "Detects known credential dumping tools and techniques"
        author = "ActiveCyberDefense"
        date = "2026-07-28"
        severity = "critical"
        mitre = "T1003"
    strings:
        $m1 = "mimikatz" nocase
        $m2 = "sekurlsa" nocase
        $m3 = "logonpasswords" nocase
        $m4 = "wdigest" nocase
        $m5 = "kerberos" nocase
        $m6 = "procdump" nocase
        $m7 = "lsass" nocase
        $m8 = "lsass.exe" nocase
        $m9 = "MiniDumpWriteDump" nocase
        $m10 = "samdump" nocase
        $m11 = "pwdump" nocase
        $m12 = "fgdump" nocase
    condition:
        2 of ($m1,$m2,$m3,$m4,$m5)
        or
        ($m6 or $m9) and $m7
        or
        3 of ($m10,$m11,$m12)
}

rule Registry_SAM_Security_Hive_Export {
    meta:
        description = "Detects commands that export SAM/SECURITY registry hives"
        author = "ActiveCyberDefense"
        date = "2026-07-28"
        severity = "critical"
        mitre = "T1003.002"
    strings:
        $reg1 = "reg save" nocase
        $reg2 = "reg export" nocase
        $hive1 = "sam" nocase
        $hive2 = "security" nocase
        $hive3 = "system" nocase
        $hive4 = "hklm" nocase
    condition:
        ($reg1 or $reg2) and (2 of ($hive*))
}

// ─── C2 Frameworks ────────────────────────────────────────────

rule CobaltStrike_Beacon_Indicators {
    meta:
        description = "Detects Cobalt Strike beacon configurations and artifacts"
        author = "ActiveCyberDefense"
        date = "2026-07-28"
        severity = "critical"
        mitre = "T1071, T1573"
    strings:
        $cs1 = "ReflectiveLoader" nocase
        $cs2 = "beacon" nocase
        $cs3 = "%cobalt%" nocase
        $cs4 = "MSSE-" nocase
        $cs5 = "jquery" nocase
        $cs6 = "sleeptime" nocase
        $cs7 = "pipename" nocase
        $cs8 = "spawnto" nocase
    condition:
        3 of them
}

rule Empire_PowerShell_Agent {
    meta:
        description = "Detects Empire/PowerShell Empire agent staging"
        author = "ActiveCyberDefense"
        date = "2026-07-28"
        severity = "critical"
        mitre = "T1059.001, T1071"
    strings:
        $e1 = "Invoke-Empire" nocase
        $e2 = "stage.ps1" nocase
        $e3 = "agent.ps1" nocase
        $e4 = "login.aspx" nocase
        $e5 = "admin/get.php" nocase
        $e6 = "news.php" nocase
        $e7 = "DefaultProfile" nocase
        $e8 = "Keysafe" nocase
    condition:
        2 of them
}

// ─── Living-off-the-Land Binaries (LOLBins) ──────────────────

rule LOLBin_Usage_Chains {
    meta:
        description = "Detects common LOLBin chains used for execution and defense evasion"
        author = "ActiveCyberDefense"
        date = "2026-07-28"
        severity = "medium"
        mitre = "T1218, T1055"
    strings:
        $l1 = "mshta.exe" nocase
        $l2 = "rundll32.exe" nocase
        $l3 = "regsvr32.exe" nocase
        $l4 = "certutil.exe" nocase
        $l5 = "bitsadmin.exe" nocase
        $l6 = "msiexec.exe" nocase
        $l7 = "wmic.exe" nocase
        $l8 = "cmstp.exe" nocase
        $l9 = "cscript.exe" nocase
        $l10 = "wscript.exe" nocase
        $l11 = "msbuild.exe" nocase
        $l12 = "installutil.exe" nocase
    condition:
        (3 of ($l*)) and filesize < 5MB
}

rule Certutil_Abuse {
    meta:
        description = "Detects certutil abuse for file download/encode/decode"
        author = "ActiveCyberDefense"
        date = "2026-07-28"
        severity = "high"
        mitre = "T1140, T1105"
    strings:
        $c1 = "certutil" nocase
        $c2 = "-urlcache" nocase
        $c3 = "-decode" nocase
        $c4 = "-encode" nocase
        $c5 = "-split" nocase
        $c6 = "http" nocase
    condition:
        $c1 and (2 of ($c2,$c3,$c4,$c5)) and $c6
}

// ─── Ransomware Indicators ────────────────────────────────────

rule Ransomware_Encryption_APIs {
    meta:
        description = "Detects usage of Windows encryption APIs commonly used in ransomware"
        author = "ActiveCyberDefense"
        date = "2026-07-28"
        severity = "high"
        mitre = "T1486"
    strings:
        $e1 = "CryptAcquireContext" nocase
        $e2 = "CryptEncrypt" nocase
        $e3 = "CryptGenKey" nocase
        $e4 = "CryptDeriveKey" nocase
        $e5 = "CryptDecrypt" nocase
        $e6 = "BCryptEncrypt" nocase
        $e7 = "BCryptGenKey" nocase
        $e8 = "BCryptGenerateSymmetricKey" nocase
    condition:
        3 of them
}

rule Ransomware_Note_Pattern {
    meta:
        description = "Detects ransomware note file patterns"
        author = "ActiveCyberDefense"
        date = "2026-07-28"
        severity = "critical"
        mitre = "T1486"
    strings:
        $r1 = "readme" nocase
        $r2 = "decrypt" nocase
        $r3 = "restore" nocase
        $r4 = "recover" nocase
        $r5 = "your files" nocase
        $r6 = "bitcoin" nocase
        $r7 = "ransom" nocase
        $r8 = "payment" nocase
    condition:
        3 of ($r1,$r2,$r3,$r4) and 2 of ($r5,$r6,$r7,$r8)
}

// ─── Persistence ──────────────────────────────────────────────

rule Scheduled_Task_Persistence {
    meta:
        description = "Detects PowerShell commands creating scheduled tasks for persistence"
        author = "ActiveCyberDefense"
        date = "2026-07-28"
        severity = "high"
        mitre = "T1053.005"
    strings:
        $s1 = "Register-ScheduledTask" nocase
        $s2 = "New-ScheduledTaskAction" nocase
        $s3 = "New-ScheduledTaskTrigger" nocase
        $s4 = "schtasks /create" nocase
        $s5 = "StartBound" nocase
        $s6 = "Daily" nocase
        $s7 = "AtStartup" nocase
        $s8 = "AtLogon" nocase
    condition:
        (1 of ($s1,$s2,$s3,$s4)) and (1 of ($s5,$s6,$s7,$s8))
}

// ─── Defense Evasion ──────────────────────────────────────────

rule AMSI_Bypass_Attempt {
    meta:
        description = "Detects common AMSI bypass techniques in PowerShell/VBS/JS"
        author = "ActiveCyberDefense"
        date = "2026-07-28"
        severity = "high"
        mitre = "T1562.001"
    strings:
        $a1 = "amsiInitFailed" nocase
        $a2 = "AmsiScanBuffer" nocase
        $a3 = "amsi.dll" nocase
        $a4 = "AmsiUtils" nocase
        $a5 = "amsiContext" nocase
        $a6 = "[Ref].Assembly.GetType" nocase
        $a7 = "SetValue($null,$true)" nocase
        $a8 = "NonPublic,Static" nocase
    condition:
        3 of them
}

rule ETW_Patching {
    meta:
        description = "Detects attempts to patch or disable ETW (Event Tracing for Windows)"
        author = "ActiveCyberDefense"
        date = "2026-07-28"
        severity = "high"
        mitre = "T1562.006"
    strings:
        $e1 = "EtwEventWrite" nocase
        $e2 = "ntdll.dll" nocase
        $e3 = "NtTraceEvent" nocase
        $e4 = "EtwpCreateEtwThread" nocase
        $e5 = "[System.Runtime.InteropServices.Marshal]::Copy" nocase
        $e6 = "0xEB" nocase
    condition:
        2 of them
}

// ─── Packed / Obfuscated Binaries ─────────────────────────────

rule Packed_Binary_Indicators {
    meta:
        description = "Detects files with strong indicators of packing or obfuscation"
        author = "ActiveCyberDefense"
        date = "2026-07-28"
        severity = "medium"
        mitre = "T1027"
    strings:
        $p1 = "UPX" nocase
        $p2 = "Themida" nocase
        $p3 = "VMProtect" nocase
        $p4 = "ASPack" nocase
        $p5 = "PECompact" nocase
        $p6 = "MPRESS" nocase
        $p7 = "Enigma" nocase
        $p8 = "Obsidium" nocase
    condition:
        any of them
}

// ─── Network Tools Abuse ──────────────────────────────────────

rule Suspicious_Network_Tools {
    meta:
        description = "Detects network reconnaissance & tunneling tools"
        author = "ActiveCyberDefense"
        date = "2026-07-28"
        severity = "medium"
        mitre = "T1049, T1572"
    strings:
        $n1 = "nmap" nocase
        $n2 = "netcat" nocase
        $n3 = "ncat" nocase
        $n4 = "socat" nocase
        $n5 = "plink.exe" nocase
        $n6 = "ngrok" nocase
        $n7 = "tunneling" nocase
        $n8 = "portfwd" nocase
        $n9 = "chisel" nocase
        $n10 = "frpc" nocase
    condition:
        2 of them and filesize < 10MB
}
