# Renders the TroubleshooterX logo to a PNG and a multi-size Windows ICO.
# Requires Windows PowerShell with System.Drawing (built into Windows).
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File assets\make-icon.ps1
#
# The design matches assets\logo.svg: a rounded navy-to-teal tile with a shield
# outline and a heartbeat line.

param([string]$OutDir = $PSScriptRoot)

Add-Type -AssemblyName System.Drawing

$design = 1024
$navy = [System.Drawing.Color]::FromArgb(255, 11, 31, 58)
$teal = [System.Drawing.Color]::FromArgb(255, 14, 124, 134)
$white = [System.Drawing.Color]::White

function New-LogoBitmap([int]$size) {
    $bitmap = New-Object System.Drawing.Bitmap($size, $size, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
    $graphics.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $graphics.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $graphics.Clear([System.Drawing.Color]::Transparent)
    $scale = [single]($size / $design)
    $graphics.ScaleTransform($scale, $scale)

    # Rounded tile with a diagonal gradient.
    $radius = [single]200
    $tile = New-Object System.Drawing.Drawing2D.GraphicsPath
    $tile.AddArc([single]64, [single]64, 2 * $radius, 2 * $radius, 180, 90)
    $tile.AddArc([single](64 + 896 - 2 * $radius), [single]64, 2 * $radius, 2 * $radius, 270, 90)
    $tile.AddArc([single](64 + 896 - 2 * $radius), [single](64 + 896 - 2 * $radius), 2 * $radius, 2 * $radius, 0, 90)
    $tile.AddArc([single]64, [single](64 + 896 - 2 * $radius), 2 * $radius, 2 * $radius, 90, 90)
    $tile.CloseFigure()
    $rect = New-Object System.Drawing.RectangleF([single]64, [single]64, [single]896, [single]896)
    $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush($rect, $navy, $teal, [single]45)
    $graphics.FillPath($brush, $tile)

    # Shield outline.
    $shield = New-Object System.Drawing.Drawing2D.GraphicsPath
    $shield.AddLine([single]330, [single]300, [single]694, [single]300)
    $shield.AddLine([single]694, [single]300, [single]694, [single]560)
    $shield.AddBezier([single]694, [single]560, [single]694, [single]690, [single]610, [single]760, [single]512, [single]800)
    $shield.AddBezier([single]512, [single]800, [single]414, [single]760, [single]330, [single]690, [single]330, [single]560)
    $shield.CloseFigure()
    $shieldPen = New-Object System.Drawing.Pen($white, [single]44)
    $shieldPen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
    $graphics.DrawPath($shieldPen, $shield)

    # Heartbeat line.
    $pulsePen = New-Object System.Drawing.Pen($white, [single]36)
    $pulsePen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $pulsePen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    $pulsePen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
    $points = [System.Drawing.PointF[]]@(
        (New-Object System.Drawing.PointF([single]380, [single]540)),
        (New-Object System.Drawing.PointF([single]460, [single]540)),
        (New-Object System.Drawing.PointF([single]495, [single]470)),
        (New-Object System.Drawing.PointF([single]540, [single]610)),
        (New-Object System.Drawing.PointF([single]575, [single]540)),
        (New-Object System.Drawing.PointF([single]645, [single]540))
    )
    $graphics.DrawLines($pulsePen, $points)

    $pulsePen.Dispose()
    $shieldPen.Dispose()
    $shield.Dispose()
    $brush.Dispose()
    $tile.Dispose()
    $graphics.Dispose()
    return $bitmap
}

function Get-PngBytes([System.Drawing.Bitmap]$bitmap) {
    $stream = New-Object System.IO.MemoryStream
    $bitmap.Save($stream, [System.Drawing.Imaging.ImageFormat]::Png)
    $bytes = $stream.ToArray()
    $stream.Dispose()
    return , $bytes
}

# Large PNG used in documentation and the README.
$large = New-LogoBitmap 1024
$large.Save((Join-Path $OutDir 'icon.png'), [System.Drawing.Imaging.ImageFormat]::Png)
$large.Dispose()

# Multi-resolution ICO. PNG-compressed entries are supported by Windows Vista+.
$sizes = @(16, 24, 32, 48, 64, 128, 256)
$entries = @()
foreach ($size in $sizes) {
    $bitmap = New-LogoBitmap $size
    $entries += [pscustomobject]@{ Size = $size; Data = (Get-PngBytes $bitmap) }
    $bitmap.Dispose()
}

$icoPath = Join-Path $OutDir 'icon.ico'
$file = [System.IO.File]::Create($icoPath)
$writer = New-Object System.IO.BinaryWriter($file)
$writer.Write([uint16]0)
$writer.Write([uint16]1)
$writer.Write([uint16]$entries.Count)
$offset = 6 + 16 * $entries.Count
foreach ($entry in $entries) {
    $dimension = if ($entry.Size -ge 256) { 0 } else { $entry.Size }
    $writer.Write([byte]$dimension)
    $writer.Write([byte]$dimension)
    $writer.Write([byte]0)
    $writer.Write([byte]0)
    $writer.Write([uint16]1)
    $writer.Write([uint16]32)
    $writer.Write([uint32]$entry.Data.Length)
    $writer.Write([uint32]$offset)
    $offset += $entry.Data.Length
}
foreach ($entry in $entries) {
    $writer.Write($entry.Data)
}
$writer.Dispose()
$file.Dispose()

Write-Output "Wrote $(Join-Path $OutDir 'icon.png') and $icoPath ($($entries.Count) sizes)"
