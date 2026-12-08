param(
    [string]$File = "",
    [int]$Slot = 0
)

$ErrorActionPreference = "Stop"

$previewDir = Join-Path $PSScriptRoot "..\preview"
$maxSlots = 5

if ($env:RIGPORT_PREVIEW_URL) {
    $baseUrl = $env:RIGPORT_PREVIEW_URL.TrimEnd('/')
} else {
    $baseUrl = $null
    # 1. Try RigPort's own local Admin API (always knows the active Tailscale Funnel URL)
    try {
        $status = Invoke-RestMethod -Uri "http://127.0.0.1:8080/api/status" -TimeoutSec 2 -ErrorAction Stop
        $pub = $status.public_url
        if (-not $pub -and $status.endpoint) { $pub = $status.endpoint.base_url }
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

if (-not (Test-Path $previewDir)) {
    New-Item -ItemType Directory -Path $previewDir -Force | Out-Null
}

# Pick slot: explicit 1..5 or auto-rotate using .slot counter
$slotFile = Join-Path $previewDir ".slot"
if ($Slot -ge 1 -and $Slot -le $maxSlots) {
    $chosenSlot = $Slot
} else {
    $last = 0
    if (Test-Path $slotFile) {
        [int]::TryParse((Get-Content $slotFile -Raw).Trim(), [ref]$last) | Out-Null
    }
    $chosenSlot = ($last % $maxSlots) + 1
    Set-Content -Path $slotFile -Value $chosenSlot -NoNewline
}

$targetName = "slot$chosenSlot.png"
$targetPath = Join-Path $previewDir $targetName

if ($File -ne "") {
    if (-not (Test-Path $File)) {
        Write-Error "File not found: $File"
        exit 1
    }
    $ext = [System.IO.Path]::GetExtension($File).ToLowerInvariant()
    if ($ext -in @(".png", ".jpg", ".jpeg", ".webp", ".gif", ".mp4", ".webm", ".mov", ".mkv")) {
        $targetName = "slot$chosenSlot$ext"
        $targetPath = Join-Path $previewDir $targetName
        # Remove any previous file in this slot with a different extension
        Get-ChildItem -Path $previewDir -Filter "slot$chosenSlot.*" | Remove-Item -Force -ErrorAction SilentlyContinue
    }
    Copy-Item -Path $File -Destination $targetPath -Force
} else {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing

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
}

$ts = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
Write-Output "$baseUrl/${targetName}?t=$ts"