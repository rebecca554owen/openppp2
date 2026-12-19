param([Parameter(Mandatory)][string]$Executable, [switch]$LayoutPreview, [switch]$AllPages, [switch]$Overflow)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public class NativeCapture {
    [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint msg, int key, int pos);
    [DllImport("user32.dll")] public static extern bool ClientToScreen(IntPtr h, ref Point pt);
    [StructLayout(LayoutKind.Sequential)] public struct Point {public int x,y;}
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint flags);
    [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr h, out Rect rect);
    [DllImport("user32.dll")] public static extern IntPtr SetThreadDpiAwarenessContext(IntPtr ctx);
    [StructLayout(LayoutKind.Sequential)] public struct Rect {public int x,y,w,h;}
}
"@
[void][NativeCapture]::SetThreadDpiAwarenessContext([IntPtr](-4))
foreach ($scale in '1.25','1.5') {
    if (!$LayoutPreview -and (Get-Process ppp,openppp2-native,openppp2-client-app -ErrorAction SilentlyContinue)) {throw 'Active session'}
    $env:SLINT_SCALE_FACTOR=$scale
    $last = if ($LayoutPreview -and $AllPages) {5} else {0}
    $windows=@()
    for ($page = 0; $page -le $last; $page++) {
    $suffix = if ($page -gt 0) {"-$page"} else {""}
    $arguments = @('--smoke')
    $prefix = 'aa70-scale'
    if ($LayoutPreview) {
        $arguments += '--layout-preview'
        $arguments += "--preview-page=$page"
        $prefix = 'aa70-layout'
        if ($Overflow) {
            $arguments += '--preview-overflow'
            $prefix = 'aa70-overflow'
        }
    }
    $p=Start-Process $Executable -ArgumentList $arguments -PassThru
    Start-Sleep -Milliseconds 1800
    $p.Refresh()
    if ($p.HasExited -or $p.Path -ne $Executable -or !$p.MainWindowHandle) {throw 'Invalid window'}
    $h=$p.MainWindowHandle
    $r=New-Object NativeCapture+Rect
    if (![NativeCapture]::GetClientRect($h,[ref]$r)) {throw 'Missing client area'}
    $captures = if ($Overflow -and $LayoutPreview -and $page -eq 0) {2} else {1}
    for ($pass=0; $pass -lt $captures; $pass++) {
    if ($pass -eq 1) {
        $pt=New-Object NativeCapture+Point
        $pt.x=$r.w-[int](120*[double]$scale)
        $pt.y=[int]($r.h/2)
        [void][NativeCapture]::PostMessage($h,512,0,($pt.y -shl 16) -bor $pt.x)
        if (![NativeCapture]::ClientToScreen($h,[ref]$pt)) {throw 'Invalid position'}
        $pos=($pt.y -shl 16) -bor ($pt.x -band 65535)
        foreach ($tick in 1..15) {
            [void][NativeCapture]::PostMessage($h,522,(-120 -shl 16),$pos)
            Start-Sleep -Milliseconds 20
        }
        Start-Sleep -Milliseconds 500
        $suffix='-bottom'
    }
    $bmp=New-Object Drawing.Bitmap($r.w,$r.h)
    $g=[Drawing.Graphics]::FromImage($bmp)
    $dc=$g.GetHdc()
    try { if (![NativeCapture]::PrintWindow($h,$dc,3)) {throw 'Capture failed'} }
    finally {$g.ReleaseHdc($dc);$g.Dispose()}
    $bmp.Save("$env:TEMP\$prefix-$scale$suffix.png",[Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    }
    $windows += $p
    "$scale page $page $($r.w) x $($r.h)"
    }
    foreach($p in $windows) {
    if (!$p.WaitForExit(25000) -or $p.ExitCode -ne 0) {throw 'Smoke test failed'}
    }
}
