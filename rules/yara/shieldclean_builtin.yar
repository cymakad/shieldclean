/*
  ShieldClean built-in YARA rules.
  Naming = severity: MAL_* / EICAR* -> malicious (auto-quarantine).
  Everything else -> suspicious (score bump, user decides).
  Keep this set small and low-false-positive; import community packs
  (YARA-Rules, ReversingLabs, Neo23x0 signature-base) via the GUI/CLI
  after reviewing their licences and FP behaviour.
*/

rule EICAR_Test_File
{
    meta:
        description = "EICAR standard anti-malware test file"
        author = "ShieldClean"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule Suspicious_PowerShell_Encoded_Download
{
    meta:
        description = "PowerShell encoded command + download cradle in one file"
        author = "ShieldClean"
    strings:
        $enc1 = "-enc" nocase
        $enc2 = "-EncodedCommand" nocase
        $dl1 = "DownloadString" nocase
        $dl2 = "DownloadFile" nocase
        $dl3 = "Invoke-Expression" nocase
        $dl4 = "IEX(" nocase
        $hidden = "-WindowStyle Hidden" nocase
    condition:
        filesize < 2MB and
        (1 of ($enc1, $enc2)) and (1 of ($dl1, $dl2, $dl3, $dl4))
        and $hidden
}

rule Suspicious_Office_Macro_Shell
{
    meta:
        description = "Office macro strings spawning a shell / downloading"
        author = "ShieldClean"
    strings:
        $auto1 = "AutoOpen" nocase
        $auto2 = "Document_Open" nocase
        $auto3 = "Workbook_Open" nocase
        $shell1 = "Shell(" nocase
        $shell2 = "WScript.Shell" nocase
        $shell3 = "powershell" nocase
        $url = "http" nocase
    condition:
        filesize < 10MB and
        (1 of ($auto1, $auto2, $auto3)) and
        (1 of ($shell1, $shell2, $shell3)) and $url
}

rule Suspicious_Ransomware_Note_Strings
{
    meta:
        description = "Ransom-note phrasing combined with crypto/payment terms"
        author = "ShieldClean"
    strings:
        $a = "your files have been encrypted" nocase
        $b = "all your files are encrypted" nocase
        $c = "decrypt your files" nocase
        $pay1 = "bitcoin" nocase
        $pay2 = "BTC" 
        $pay3 = ".onion" nocase
    condition:
        filesize < 1MB and (1 of ($a, $b, $c)) and (1 of ($pay1, $pay2, $pay3))
}
