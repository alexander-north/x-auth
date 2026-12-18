# Run once in PowerShell 7 as the recovery owner. Never overwrite an existing key.
$ErrorActionPreference = 'Stop'
$dir = if ($env:XAUTH_RECOVERY_DIR) { $env:XAUTH_RECOVERY_DIR } else { Join-Path $env:LOCALAPPDATA 'XAuthRecovery' }
[void][IO.Directory]::CreateDirectory($dir)
$key = Join-Path $dir 'recovery.dpapi'
if (!(Test-Path -LiteralPath $key)) {
  $rsa = [Security.Cryptography.RSA]::Create(3072)
  $protected = [Security.Cryptography.ProtectedData]::Protect($rsa.ExportPkcs8PrivateKey(),$null,'CurrentUser')
  $stream = [IO.File]::Open($key,'CreateNew','Write')
  try { $stream.Write($protected) } finally { $stream.Dispose() }
} else {
  $rsa = [Security.Cryptography.RSA]::Create()
  $rsa.ImportPkcs8PrivateKey([Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($key),$null,'CurrentUser'),[ref]$null)
}
[Convert]::ToBase64String($rsa.ExportSubjectPublicKeyInfo())
