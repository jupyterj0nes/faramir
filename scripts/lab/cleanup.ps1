$ErrorActionPreference = 'Continue'
# Undoes plant.ps1 and restores the audit policy.
reg delete 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' /v lab-updater /f 2>$null | Out-Null
reg delete 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' /v lab-sync /f 2>$null | Out-Null
& sc.exe delete LabSvc 2>$null | Out-Null
& schtasks /Delete /TN '\Microsoft\Windows\LabMaint\Cleanup' /F 2>$null | Out-Null
reg delete 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\sethc.exe' /f 2>$null | Out-Null
$orig = if (Test-Path 'C:\Windows\Temp\lab2\userinit.txt') { (Get-Content 'C:\Windows\Temp\lab2\userinit.txt' -Raw).Trim() } else { 'C:\Windows\system32\userinit.exe,' }
reg add 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' /v Userinit /t REG_SZ /d $orig /f | Out-Null
Remove-Item 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp\lab-start.bat' -Force -ErrorAction SilentlyContinue
reg delete 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce' /v lab-once /f 2>$null | Out-Null
Get-WmiObject -Namespace root\subscription -Class __FilterToConsumerBinding | Where-Object { $_.Filter -like '*LabFilter*' } | Remove-WmiObject
Get-WmiObject -Namespace root\subscription -Class CommandLineEventConsumer -Filter "Name='LabConsumer'" | Remove-WmiObject
Get-WmiObject -Namespace root\subscription -Class __EventFilter -Filter "Name='LabFilter'" | Remove-WmiObject
foreach ($p in 'C:\Users\Public\labupd.exe', 'C:\Users\Public\svchost.exe', 'C:\Users\Public\invoice.pdf.exe', 'C:\Users\Public\lab.b64', 'C:\Users\Public\lab.bin', 'C:\Windows\Temp\a8f3k2q9.exe') { Remove-Item $p -Force -ErrorAction SilentlyContinue }
Remove-Item 'C:\ProgramData\labsvc' -Recurse -Force -ErrorAction SilentlyContinue
& auditpol /set /subcategory:"Process Creation" /success:disable | Out-Null
reg delete 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' /v ProcessCreationIncludeCmdLine_Enabled /f 2>$null | Out-Null
Write-Output ('userinit now: ' + (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon').Userinit)
Write-Output ('run values: ' + ((Get-Item 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run').Property -join ','))
Write-Output ('wmi filters: ' + (Get-WmiObject -Namespace root\subscription -Class __EventFilter | Measure-Object).Count)
Write-Output 'cleaned'
