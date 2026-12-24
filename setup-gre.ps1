param(
 [string]$VM='D:\Codex\Projects\SEED-Network-Labs\VMware\SEED-Ubuntu20.04\SEED-Ubuntu20.04.vmx',
 [string]$Vmrun='D:\1\vmrun.exe',
 [string]$User='seed',
 [string]$HostIP='192.168.237.1',
 [PSCredential]$Credential
)
$ErrorActionPreference='Stop'
if (!$Credential) {$Credential=Get-Credential -UserName $User -Message 'SEED Ubuntu guest login'}
$auth=@('-gu',$Credential.UserName,'-gp',$Credential.GetNetworkCredential().Password)
function Invoke-GuestTool([string]$Action,[string[]]$ParamsList){
 & $Vmrun @auth $Action $VM @ParamsList
 if ($LASTEXITCODE -ne 0) {throw "vmrun failed ($Action)"}
}
if (!((& $Vmrun list) -contains $VM)) {& $Vmrun start $VM nogui; Start-Sleep -Seconds 18}
$cfg=Join-Path $PSScriptRoot '.gre-local.json'
$stage='/tmp/flowguard-'+[guid]::NewGuid().ToString('N')
$temp=Join-Path $PSScriptRoot ([guid]::NewGuid().ToString('N')+'.tmp')
$dir='/run/flowguard-lab'
try {
 Invoke-GuestTool runScriptInGuest @('/bin/bash',"set -e; umask 077; mkdir $stage; ip -4 -o addr show enp0s16 | tr -s ' ' | cut -d ' ' -f4 | cut -d / -f1 >$stage/ip")
 Invoke-GuestTool copyFileFromGuestToHost @("$stage/ip",$temp)
 $ip=[ipaddress]::Parse((Get-Content $temp -Raw).Trim()).ToString()
 if ($ip -notlike '192.168.237.*' -or $HostIP -ne '192.168.237.1') {throw 'Expected the lab VMnet8 subnet'}
 $token=[guid]::NewGuid().ToString('N')+[guid]::NewGuid().ToString('N')
 Set-Content $temp $token -Encoding ascii
 Invoke-GuestTool copyFileFromHostToGuest @($temp,"$stage/token")
 foreach ($f in 'gre_lab.py','demo.pcap') {Invoke-GuestTool copyFileFromHostToGuest @((Join-Path $PSScriptRoot $f),"$stage/$f")}
 $script="set -e; sudo -n install -d -m 700 $dir; sudo -n install -m 600 $stage/token $stage/demo.pcap $stage/gre_lab.py $dir/; sudo -n systemctl stop flowguard-demo.service || true; sudo -n systemd-run --collect --unit=flowguard-demo /usr/bin/python3 -I $dir/gre_lab.py $ip $HostIP; rm -f $stage/token $stage/demo.pcap $stage/gre_lab.py $stage/ip; rmdir $stage"
 Invoke-GuestTool runScriptInGuest @('/bin/bash',$script)
 Start-Sleep -Seconds 2
 $test=[Net.Sockets.TcpClient]::new()
 try {$test.Connect($ip,18766)} finally {$test.Dispose()}
 @{ip=$ip;token=$token} | ConvertTo-Json | Set-Content -Encoding ascii $cfg
 Write-Host "GRE lab started at $ip"
} finally {if(Test-Path -LiteralPath $temp){Remove-Item -LiteralPath $temp}}
