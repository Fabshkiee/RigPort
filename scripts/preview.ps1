param(
    [string]$File = "",
    [string[]]$Files = @(),
    [int]$Slot = 0,
    [switch]$Clear
)

$ErrorActionPreference = "Stop"

$previewDir = Join-Path $PSScriptRoot "..\preview"
$templateHtml = Join-Path $PSScriptRoot "preview-gallery.html"
$indexHtml = Join-Path $previewDir "index.html"
$manifestPath = Join-Path $previewDir "manifest.json"
$maxSlots = 10

if (-not (Test-Path $previewDir)) {
    New-Item -ItemType Directory -Path $previewDir -Force | Out-Null
}
if ((Test-Path $templateHtml) -and (-not (Test-Path $indexHtml))) {
    Copy-Item -Path $templateHtml -Destination $indexHtml -Force
}

if ($env:RIGPORT_PREVIEW_URL) {
    $baseUrl = $env:RIGPORT_PREVIEW_URL.TrimEnd('/')
} else {
    $baseUrl = $null
    # 1. Try RigPort Hub's unauthenticated RFC 9728 discovery endpoint
    try {
        $meta = Invoke-RestMethod -Uri "http://127.0.0.1:3000/.well-known/oauth-protected-resource" -TimeoutSec 2 -ErrorAction Stop
        $pub = $meta.resource
        if ($pub -and $pub -match '^https://') {
            $baseUrl = ($pub.TrimEnd('/') -replace '/mcp$', '') + "/preview"
        }
    } catch {}

    # 2. Fallback: query Tailscale CLI directly
    if (-not $baseUrl) {
        $tsCandidates = @(
            "tailscale",
            "$env:USERPROFILE\scoop\shims\tailscale.exe",
            "$env:USERPROFILE\scoop\apps\tailscale\current\tailscale.exe",
            "C:\Program Files\Tailscale\tailscale.exe"
        )
        foreach ($tsBin in $tsCandidates) {
            try {
                $tsJson = & $tsBin status --json 2>$null | ConvertFrom-Json
                if ($tsJson.Self.DNSName) {
                    $baseUrl = "https://$($tsJson.Self.DNSName.TrimEnd('.'))/preview"
                    break
                }
            } catch {}
        }
    }

    if (-not $baseUrl) {
        $baseUrl = "http://127.0.0.1:8080/preview"
    }
}

# Load existing manifest
$manifest = @()
if ((-not $Clear) -and (Test-Path $manifestPath)) {
    try {
        $loaded = Get-Content -Path $manifestPath -Raw | ConvertFrom-Json
        if ($loaded -is [System.Array]) { $manifest = @($loaded) }
        elseif ($null -ne $loaded) { $manifest = @($loaded) }
    } catch { $manifest = @() }
}
if ($Clear) {
    Get-ChildItem -Path $previewDir -Filter "slot*.*" | Remove-Item -Force -ErrorAction SilentlyContinue
}

$slotFile = Join-Path $previewDir ".slot"
function Get-NextSlot([int]$ExplicitSlot) {
    if ($ExplicitSlot -ge 1 -and $ExplicitSlot -le $maxSlots) { return $ExplicitSlot }
    $last = 0
    if (Test-Path $slotFile) {
        [int]::TryParse((Get-Content $slotFile -Raw).Trim(), [ref]$last) | Out-Null
    }
    $next = ($last % $maxSlots) + 1
    Set-Content -Path $slotFile -Value $next -NoNewline
    return $next
}

$videoExts = @(".mp4", ".webm", ".mov", ".mkv")
$allowedExts = @(".png", ".jpg", ".jpeg", ".webp", ".gif") + $videoExts
$ts = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()

$inputs = @()
if ($Files.Count -gt 0) { $inputs += $Files }
if ($File -ne "") { $inputs += $File }

if ($inputs.Count -gt 0) {
    foreach ($f in $inputs) {
        if (-not (Test-Path $f)) {
            Write-Error "File not found: $f"
            exit 1
        }
        $chosenSlot = Get-NextSlot $Slot
        $Slot = 0
        $ext = [System.IO.Path]::GetExtension($f).ToLowerInvariant()
        if ($ext -notin $allowedExts) { $ext = ".png" }
        $targetName = "slot$chosenSlot$ext"
        $targetPath = Join-Path $previewDir $targetName
        Get-ChildItem -Path $previewDir -Filter "slot$chosenSlot.*" | Remove-Item -Force -ErrorAction SilentlyContinue
        Copy-Item -Path $f -Destination $targetPath -Force

        $kind = if ($ext -in $videoExts) { "video" } else { "image" }
        $manifest = @($manifest | Where-Object { $_.slot -ne $chosenSlot })
        $manifest = @([pscustomobject]@{
            slot = $chosenSlot
            file = $targetName
            name = [System.IO.Path]::GetFileName($f)
            type = $kind
            ts   = $ts
        }) + $manifest
    }
} else {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    $chosenSlot = Get-NextSlot $Slot
    $targetName = "slot$chosenSlot.png"
    $targetPath = Join-Path $previewDir $targetName

    $bounds = [System.Windows.Forms.SystemInformation]::VirtualScreen
    $bitmap = New-Object System.Drawing.Bitmap($bounds.Width, $bounds.Height)
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    try {
        $graphics.CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size)
        Get-ChildItem -Path $previewDir -Filter "slot$chosenSlot.*" | Remove-Item -Force -ErrorAction SilentlyContinue
        $bitmap.Save($targetPath, [System.Drawing.Imaging.ImageFormat]::Png)
    } finally {
        $graphics.Dispose()
        $bitmap.Dispose()
    }

    $manifest = @($manifest | Where-Object { $_.slot -ne $chosenSlot })
    $manifest = @([pscustomobject]@{
        slot = $chosenSlot
        file = $targetName
        name = "screenshot_$ts.png"
        type = "image"
        ts   = $ts
    }) + $manifest
}

$manifest = @($manifest | Select-Object -First $maxSlots)
ConvertTo-Json -InputObject $manifest -Depth 3 | Set-Content -Path $manifestPath -Encoding UTF8
Write-Output "$baseUrl/?t=$ts"
