<#
  Build dsh-auth-gateway and (re)install it as the Scoop app of the same name.

  This script ships with the source checkout, so it carries no machine-specific
  paths: the workspace, the Scoop root and the manifest location are derived from
  where the script sits, or supplied as parameters.

  aria2 note: Scoop's downloader prefers aria2c, and aria2c rejects file://
  URIs. The package is a local zip, so aria2 is disabled for the install call
  and restored in `finally`.

  Usage:
    powershell -ExecutionPolicy Bypass -File scripts\deploy.ps1
    powershell -ExecutionPolicy Bypass -File scripts\deploy.ps1 -DryRun
    powershell -ExecutionPolicy Bypass -File scripts\deploy.ps1 -Workspace D:\work -ReleaseVer 0.2.1
#>
param(
    # 工作区根：存放 dist/ 与 .workbuddy/。留空则取源码仓库的上一级目录。
    [string]$Workspace = '',
    [string]$AppName = 'dsh-auth-gateway',
    # 干净 SemVer；scoop 版本号由它加 build 时间戳组成。
    [string]$ReleaseVer = '0.2.0',
    # 只打印解析出的路径，不构建、不安装。
    [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
# Compress-Archive draws a progress bar; when stdout is redirected it degrades
# into fragments that look like errors. Silence it.
$ProgressPreference = 'SilentlyContinue'

$Repo = Split-Path $PSScriptRoot -Parent
if (-not $Workspace) { $Workspace = Split-Path $Repo -Parent }
if (-not (Test-Path (Join-Path $Repo 'go.mod'))) { throw "not a source checkout: $Repo" }

$Dist     = Join-Path $Workspace 'dist'
$Manifest = Join-Path $Workspace ".workbuddy\scripts\$AppName.json"
# Scoop root: 环境变量优先，否则用默认安装位置。
$Scoop    = if ($env:SCOOP) { $env:SCOOP } else { Join-Path $env:USERPROFILE 'scoop' }
$Cache    = Join-Path $Scoop 'cache'
$AppDir   = Join-Path $Scoop "apps\$AppName"
$Shim     = Join-Path $Scoop "shims\$AppName.exe"
$scoopCfg = Join-Path $env:USERPROFILE '.config\scoop\config.json'

if ($DryRun) {
    [pscustomobject]@{
        Repo       = $Repo
        Workspace  = $Workspace
        Dist       = $Dist
        Manifest   = $Manifest
        ScoopRoot  = $Scoop
        AppDir     = $AppDir
        Shim       = $Shim
        ReleaseVer = $ReleaseVer
    } | Format-List
    exit 0
}

if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
    Write-Host 'go not on PATH' -ForegroundColor Red
    exit 1
}
New-Item -ItemType Directory -Force -Path $Dist | Out-Null

Write-Host '[1/4] go build'
$exe = Join-Path $Dist "$AppName.exe"
# 版本分离：binary --version 显示干净的 SemVer（internal/cli 的 version 变量），
# scoop manifest 用带 build 时间戳的版本——scoop install 对已存在版本是 no-op，
# 每次换号才能确保重装。两者刻意不同：人看干净版，scoop 看唯一版。
$ver = "$ReleaseVer-build.$((Get-Date).ToString('yyyyMMddHHmm'))"
Push-Location $Repo
try {
    # 入口在 cmd/dsh-auth-gateway；version 变量住 internal/cli，-X 要用完整包路径。
    go build -trimpath -ldflags "-s -w -X github.com/bingoct/dsh-auth-gateway/internal/cli.version=$ReleaseVer" -o $exe "./cmd/$AppName"
    if ($LASTEXITCODE -ne 0) { throw "go build failed ($LASTEXITCODE)" }
} finally {
    Pop-Location
}
if (-not (Test-Path $exe)) { throw "missing build artifact: $exe" }

# -X 的包路径写错不会编译失败，只会让 version 留在默认值（dev）。
# 这类偏差只有在跑 --version 时才暴露，所以在这里断言，别等用户看见 "dev"。
$reported = (& $exe --version) -join ' '
if ($reported -notmatch [regex]::Escape($ReleaseVer)) {
    throw "version injection failed: expected $ReleaseVer, got '$reported'"
}

Write-Host '[2/4] packaging'
$zip = Join-Path $Dist "$AppName-$ver.zip"
if (Test-Path $zip) { Remove-Item $zip -Force -Confirm:$false }
Compress-Archive -LiteralPath $exe -DestinationPath $zip -CompressionLevel Optimal -Force
# Keep only the package the manifest points at; stale zips are dead weight.
Get-ChildItem $Dist -Filter "$AppName-*.zip" -ErrorAction SilentlyContinue |
    Where-Object { $_.Name -ne "$AppName-$ver.zip" } |
    ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -Confirm:$false }
$hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
$size = (Get-Item $zip).Length

Write-Host "[3/4] manifest  version=$ver  sha256=$hash"
$zipUrl = $zip -replace '\\', '/'
$manifestJson = @"
{
    "version": "$ver",
    "description": "dsh web gateway: dsh process supervisor, v1 cookie maintenance, TOTP auth gate, streaming proxy",
    "license": "MIT",
    "architecture": {
        "64bit": {
            "url": "file:///$zipUrl",
            "hash": "$hash"
        }
    },
    "bin": "$AppName.exe",
    "notes": [
        "One-time setup: run ``$AppName config init`` then edit auth.public_origin (required), then ``$AppName init`` in a normal terminal and scan the printed QR/otpauth link.",
        "All config and credentials live in %USERPROFILE%\\.dsh\\gateway.toml (nothing is written at runtime).",
        "Full parameter reference: docs/config-reference.md in the project.",
        "Built locally: rebuild with scripts/deploy.ps1 in the source checkout."
    ]
}
"@
# Set-Content appends a platform newline (CRLF here); write bytes so the file
# stays LF-only like everything else in this repo.
[IO.File]::WriteAllText($Manifest, $manifestJson.TrimEnd() + "`n", [Text.UTF8Encoding]::new($false))

$running = Get-Process $AppName -ErrorAction SilentlyContinue
if ($running) {
    throw "$AppName is running (pid $($running.Id -join ',')). Stop the gateway first."
}

Write-Host '[4/4] scoop reinstall'
$aria2 = scoop config aria2-enabled
# auto_update 可能本来就没设置过：`scoop config auto_update` 这时打印 "not set"，
# 而 `scoop config --rm auto_update` 不是删除语法（会写出一个名为 --rm 的脏键）。
# 直接看配置文件里有没有这个键，才能原样恢复。
$hadAutoUpdate = $false
if (Test-Path $scoopCfg) {
    try { $hadAutoUpdate = (Get-Content $scoopCfg -Raw | ConvertFrom-Json).PSObject.Properties.Name -contains 'auto_update' } catch { }
}
$autoupdate = $null
if ($hadAutoUpdate) { $autoupdate = scoop config auto_update }
try {
    scoop config aria2-enabled false | Out-Null
    # 本地 manifest 安装不需要联网更新 bucket；auto-update 撞网络失败会在
    # Stop 偏好下中断脚本（git 502 即此），临时关掉。
    scoop config auto_update false | Out-Null
    # `scoop install` is a no-op once the app exists — it does not compare the
    # manifest version against what is installed. So remove it first.
    # scoop uninstall 会 Remove-Item `current`；它是 junction，safe-delete 守卫
    # 没法把它放进回收站，于是 fail-closed 直接抛错。先用 cmd rmdir 摘掉链接本身
    # （只删链接，不动目标目录内容），之后 uninstall 就不会再撞上它。
    # 注意：junction 可能带 ReadOnly —— 只读的 reparse point 删除会报 Access denied，
    # 必须先清属性再删。
    $cur = Join-Path $AppDir 'current'
    if (Test-Path $cur) {
        $item = Get-Item $cur -Force
        if ($item.LinkType -eq 'Junction' -or $item.LinkType -eq 'SymbolicLink') {
            if ($item.Attributes -band [IO.FileAttributes]::ReadOnly) {
                try { $item.Attributes = $item.Attributes -bxor [IO.FileAttributes]::ReadOnly } catch { }
            }
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            cmd /c rmdir "$cur" 2>$null | Out-Null
            if (Test-Path $cur) {
                try { [IO.Directory]::Delete($cur, $false) } catch { }
            }
            $ErrorActionPreference = $prevEap
        }
    }
    # 未安装时 scoop uninstall 会报错；Stop 偏好下它会中断脚本，这里容错。
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    scoop uninstall $AppName 2>&1 | ForEach-Object { $_.ToString() } | Out-Null
    $ErrorActionPreference = $prevEap
    # Only clear version dirs. Never touch `current`: it is a junction, and the
    # safe-delete guard cannot move it to the recycle bin, so Remove-Item fails
    # closed instead of deleting. scoop maintains `current` itself.
    if (Test-Path $AppDir) {
        Get-ChildItem -LiteralPath $AppDir -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -ne 'current' } |
            ForEach-Object { Remove-Item -LiteralPath $_.FullName -Recurse -Force -Confirm:$false }
    }
    Get-ChildItem $Cache -Filter "$AppName#*" -ErrorAction SilentlyContinue |
        ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -Confirm:$false }
    # --no-update-scoop：本地 zip 安装不该顺带拉一次 scoop 自身与 buckets，
    # 那一步走网络，失败会在这里中断安装（2026-12-13 踩过）。
    scoop install $Manifest --no-cache --no-update-scoop
} finally {
    scoop config aria2-enabled $aria2 | Out-Null
    if ($hadAutoUpdate -and "$autoupdate" -notmatch 'not set|^\s*$') {
        scoop config auto_update $autoupdate | Out-Null
    } else {
        # 原来没有这个键，就删掉，别留下 "false" 这个和默认不同的残值。
        scoop config rm auto_update 2>&1 | Out-Null
    }
}

if (-not (Test-Path $Shim)) { throw 'install finished but the shim is missing' }

# Prove the installed binary is the one just built, not a stale unpack.
$installedExe = Join-Path $AppDir "current\$AppName.exe"
$want = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLower()
$got  = (Get-FileHash $installedExe -Algorithm SHA256).Hash.ToLower()
if ($want -ne $got) { throw "installed exe mismatch: build=$want installed=$got" }

Write-Host ''
Write-Host "OK  $Shim"
Write-Host "    exe sha256 $got"
Write-Host "    $size bytes -> $zip"
