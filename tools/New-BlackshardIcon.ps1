[CmdletBinding(DefaultParameterSetName = "Icon")]
param(
    # A Windows icon with the shard drawn natively at every size Windows asks for.
    [Parameter(Mandatory, ParameterSetName = "Icon")]
    [string]$OutputPath,

    # A square PNG of the shard, white on black, like the app's window icon.
    [Parameter(Mandatory, ParameterSetName = "Png")]
    [string]$PngPath,
    [Parameter(ParameterSetName = "Png")]
    [int]$Size = 256,

    # Paints out the mark already in an image and draws the shard in its box, keeping the rest:
    # for artwork such as the installer's welcome screen, where the mark sits beside lettering.
    [Parameter(Mandatory, ParameterSetName = "Redraw")]
    [string]$RedrawPath,
    # x, y, width, height of the old mark. It is painted out with a margin, and the shard drawn
    # at its top left, as tall as it was.
    [Parameter(Mandatory, ParameterSetName = "Redraw")]
    [int[]]$Box,
    [Parameter(ParameterSetName = "Redraw")]
    [string]$Foreground = "#FFFFFF",
    [Parameter(ParameterSetName = "Redraw")]
    [string]$Background = "#000000"
)

# Every picture of the blackshard mark comes from this one table, the same bars the app draws
# (`SHARD_BARS` in src/ui.rs; a test there fails if the two differ). They used to be traced by
# hand, and the shortcut, window and installer icons each looked a little different.

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
Add-Type -AssemblyName System.Drawing

# (column, top row, bottom row) on a 7 by 9 grid.
# shard-bars-begin
$bars = @(
    @(0, 6, 9),
    @(1, 3, 6),
    @(1, 7, 9),
    @(2, 0, 3),
    @(2, 7, 8),
    @(3, 1, 4),
    @(3, 6, 8),
    @(4, 3, 7),
    @(5, 4, 6),
    @(6, 5, 6)
)
# shard-bars-end

# Draws the shard `height` pixels tall with its top-left corner at (left, top). Edges land on
# whole pixels, and small marks drop the gap between columns, exactly as the app does.
function Add-Shard([Drawing.Graphics]$Graphics, [double]$Left, [double]$Top, [double]$Height,
    [Drawing.Color]$Color) {
    $row = $Height / 9.0
    $column = $row * 1.01
    $gap = if ($column -lt 6.0) { 0.0 } else { [Math]::Max(1.0, $column * 0.06) }
    $brush = [Drawing.SolidBrush]::new($Color)
    try {
        foreach ($bar in $bars) {
            $x1 = [Math]::Round($Left + $bar[0] * $column)
            $x2 = [Math]::Round($Left + ($bar[0] + 1) * $column - $gap)
            $y1 = [Math]::Round($Top + $bar[1] * $row)
            $y2 = [Math]::Round($Top + $bar[2] * $row)
            $Graphics.FillRectangle($brush, [single]$x1, [single]$y1, [single]($x2 - $x1), [single]($y2 - $y1))
        }
    }
    finally { $brush.Dispose() }
}

function Get-ShardWidth([double]$Height) { $Height / 9.0 * 1.01 * 7.0 }

# A square tile: the shard white and centred on black, filling most of the height. The black
# tile is the app's own background, and keeps a white mark visible on a light desktop.
function New-ShardTile([int]$TileSize) {
    $bitmap = [Drawing.Bitmap]::new($TileSize, $TileSize, [Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $graphics = [Drawing.Graphics]::FromImage($bitmap)
    try {
        $graphics.Clear([Drawing.Color]::Black)
        $graphics.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::None
        $graphics.PixelOffsetMode = [Drawing.Drawing2D.PixelOffsetMode]::Half
        $height = $TileSize * 0.8
        Add-Shard $graphics (($TileSize - (Get-ShardWidth $height)) / 2.0) (($TileSize - $height) / 2.0) $height ([Drawing.Color]::White)
    }
    finally { $graphics.Dispose() }
    $bitmap
}

function Get-PngBytes([Drawing.Bitmap]$Bitmap) {
    $stream = [IO.MemoryStream]::new()
    try {
        $Bitmap.Save($stream, [Drawing.Imaging.ImageFormat]::Png)
        , $stream.ToArray()
    }
    finally { $stream.Dispose() }
}

# An icon image in the classic layout: a 32-bit bitmap, rows bottom-up, then an all-zero
# 1-bit mask (the alpha channel does the masking). Small icons are stored this way because
# parts of Windows, and .NET, read PNG-compressed icon images only at 256 pixels.
function Get-IconBitmapBytes([Drawing.Bitmap]$Bitmap) {
    $width = $Bitmap.Width
    $height = $Bitmap.Height
    $maskStride = [int]([Math]::Ceiling($width / 32.0)) * 4
    $stream = [IO.MemoryStream]::new()
    $writer = [IO.BinaryWriter]::new($stream)
    try {
        $writer.Write([uint32]40)
        $writer.Write([int32]$width)
        $writer.Write([int32]($height * 2))
        $writer.Write([uint16]1)
        $writer.Write([uint16]32)
        $writer.Write([uint32]0)
        $writer.Write([uint32]($width * $height * 4 + $maskStride * $height))
        $writer.Write([int32]0)
        $writer.Write([int32]0)
        $writer.Write([uint32]0)
        $writer.Write([uint32]0)
        for ($y = $height - 1; $y -ge 0; $y--) {
            for ($x = 0; $x -lt $width; $x++) {
                $pixel = $Bitmap.GetPixel($x, $y)
                $writer.Write([byte]$pixel.B)
                $writer.Write([byte]$pixel.G)
                $writer.Write([byte]$pixel.R)
                $writer.Write([byte]$pixel.A)
            }
        }
        $writer.Write([byte[]]::new($maskStride * $height))
        $writer.Flush()
        , $stream.ToArray()
    }
    finally { $writer.Dispose() }
}

switch ($PSCmdlet.ParameterSetName) {
    "Png" {
        $tile = New-ShardTile $Size
        try { $tile.Save([IO.Path]::GetFullPath($PngPath), [Drawing.Imaging.ImageFormat]::Png) }
        finally { $tile.Dispose() }
    }
    "Icon" {
        # Each size is drawn, not scaled from 256: a scaled-down shard blurs into grey stripes.
        $sizes = @(16, 20, 24, 32, 40, 48, 64, 256)
        $images = [Collections.Generic.List[byte[]]]::new()
        foreach ($iconSize in $sizes) {
            $tile = New-ShardTile $iconSize
            try {
                $images.Add($(if ($iconSize -ge 256) { Get-PngBytes $tile } else { Get-IconBitmapBytes $tile }))
            }
            finally { $tile.Dispose() }
        }
        $stream = [IO.File]::Open([IO.Path]::GetFullPath($OutputPath), [IO.FileMode]::Create, [IO.FileAccess]::Write)
        $writer = [IO.BinaryWriter]::new($stream)
        try {
            # ICONDIR: reserved, type 1 (icon), image count. Then one 16-byte ICONDIRENTRY per
            # image (0 stands for 256), then the PNG data the entries point at.
            $writer.Write([uint16]0)
            $writer.Write([uint16]1)
            $writer.Write([uint16]$sizes.Count)
            $offset = 6 + 16 * $sizes.Count
            for ($index = 0; $index -lt $sizes.Count; $index++) {
                $dimension = if ($sizes[$index] -ge 256) { 0 } else { $sizes[$index] }
                $writer.Write([byte]$dimension)
                $writer.Write([byte]$dimension)
                $writer.Write([byte]0)
                $writer.Write([byte]0)
                $writer.Write([uint16]1)
                $writer.Write([uint16]32)
                $writer.Write([uint32]$images[$index].Length)
                $writer.Write([uint32]$offset)
                $offset += $images[$index].Length
            }
            foreach ($image in $images) { $writer.Write($image) }
        }
        finally { $writer.Dispose() }
    }
    "Redraw" {
        $path = [IO.Path]::GetFullPath($RedrawPath)
        # Loaded through a copy, so the file is not locked while it is written back.
        $original = [Drawing.Image]::FromStream([IO.MemoryStream]::new([IO.File]::ReadAllBytes($path)))
        $bitmap = [Drawing.Bitmap]::new($original)
        $original.Dispose()
        $graphics = [Drawing.Graphics]::FromImage($bitmap)
        try {
            $graphics.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::None
            $graphics.PixelOffsetMode = [Drawing.Drawing2D.PixelOffsetMode]::Half
            $margin = 12
            $left = [Math]::Max(0, $Box[0] - $margin)
            $top = [Math]::Max(0, $Box[1] - $margin)
            $right = [Math]::Min($bitmap.Width, $Box[0] + $Box[2] + $margin)
            $bottom = [Math]::Min($bitmap.Height, $Box[1] + $Box[3] + $margin)
            $back = [Drawing.SolidBrush]::new([Drawing.ColorTranslator]::FromHtml($Background))
            try { $graphics.FillRectangle($back, $left, $top, $right - $left, $bottom - $top) } finally { $back.Dispose() }
            Add-Shard $graphics $Box[0] $Box[1] $Box[3] ([Drawing.ColorTranslator]::FromHtml($Foreground))
        }
        finally { $graphics.Dispose() }
        $bitmap.Save($path, [Drawing.Imaging.ImageFormat]::Png)
        $bitmap.Dispose()
    }
}
