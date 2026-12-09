# collect-linux-state.ps1 — gathers READ-ONLY state from the *source* Linux host of an event.
# It SSHes to {sourceip} (the host the log came from) and runs non-destructive commands there.
# Nothing is changed on the remote host.
#
# Credentials (one of):
#   * passwordless SSH key already trusted for the collector account (recommended), or
#   * an entry in collectors/linux-hosts.json:
#       { "192.168.1.10": { "user": "witness", "key": "C:\\keys\\id_ed25519" } }
# Args templated by the router: --hostname {hostname} --sourceip {sourceip} --eventid {eventid} --message {message}
param(
  [string] $Hostname = "",
  [string] $SourceIp = "",
  [string] $EventId = "",
  [string] $Message = ""
)
$ErrorActionPreference = "Continue"
. (Join-Path $PSScriptRoot "_common.ps1")

$target = if ($SourceIp) { $SourceIp } else { $Hostname }
$ssh = Join-Path $env:WINDIR "System32\OpenSSH\ssh.exe"
if (-not (Test-Path $ssh)) { $ssh = "ssh" }

# Resolve user/key from the optional hosts file; default to passwordless key auth.
$user = $null; $key = $null
$hostsFile = Join-Path $PSScriptRoot "linux-hosts.json"
if (Test-Path $hostsFile) {
  try {
    $map = Get-Content $hostsFile -Raw | ConvertFrom-Json
    $entry = $map.PSObject.Properties | Where-Object { $_.Name -in @($target, $Hostname) } | Select-Object -First 1
    if ($entry) { $user = $entry.Value.user; $key = $entry.Value.key }
  } catch { }
}

$sshArgs = @("-o","BatchMode=yes","-o","ConnectTimeout=8","-o","StrictHostKeyChecking=accept-new")
if ($user) { $sshArgs += @("-l", $user) }
if ($key)  { $sshArgs += @("-i", $key) }
$sshArgs += $target

# One read-only remote script (single SSH session).
$remote = @'
set +e
echo "==UNAME==="; uname -a
echo "==WHO==="; who 2>/dev/null
echo "==LAST==="; last -n 10 -x 2>/dev/null
echo "==IDENTITY_HASH==="; sha256sum /etc/passwd /etc/shadow /etc/group 2>/dev/null
echo "==SUDOERS_HASH==="; sha256sum /etc/sudoers /etc/sudoers.d/* 2>/dev/null
echo "==SELINUX==="; getenforce 2>/dev/null; sestatus 2>/dev/null | head
echo "==AUDITD==="; systemctl is-active auditd 2>/dev/null; auditctl -l 2>/dev/null | head -50
echo "==LISTENING==="; ss -tulpn 2>/dev/null | head -50
echo "==PKGVERIFY==="; rpm -Va --nofiles --nodigest 2>/dev/null | head -50
echo "==END==="
'@

$out = ""; $err = $null; $ok = $false
try {
  $tmp = [IO.Path]::GetTempFileName()
  $remote | Out-File -Encoding ascii -FilePath $tmp
  $out = (Get-Content $tmp -Raw | & $ssh @sshArgs "bash -s" 2>&1 | Out-String)
  $ok = ($LASTEXITCODE -eq 0)
  Remove-Item $tmp -Force -ErrorAction SilentlyContinue
} catch {
  $err = $_.Exception.Message
}

function Section($text, $name) {
  if ($text -match "(?ms)==$name===\r?\n(.*?)===") { return $Matches[1].Trim() }
  return ""
}

Write-Evidence -Collector "linux-state-remote" -Data @{
  event_id = $EventId; target = $target; message = $Message
  ssh_ok = $ok; error = $err
  uname = Section $out "UNAME"
  who = Section $out "WHO"
  last = Section $out "LAST"
  identity_hashes = Section $out "IDENTITY_HASH"
  sudoers_hashes = Section $out "SUDOERS_HASH"
  selinux = Section $out "SELINUX"
  auditd = Section $out "AUDITD"
  listening = Section $out "LISTENING"
  package_verify = Section $out "PKGVERIFY"
  raw_on_failure = if (-not $ok) { $out } else { $null }
}
