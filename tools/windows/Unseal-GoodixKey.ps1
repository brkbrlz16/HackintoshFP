# Unseal-GoodixKey.ps1 - recover the Goodix 27c6:5125 pairing key on Windows
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Input : goodix-seal.bin, saved on macOS with  fpprobe --save-seal
#         (the reader's record 0xBB010002: a DPAPI blob + 8 bytes of entropy,
#          written there by the Windows Goodix driver)
# Output: goodix-key.txt, the 32-byte pairing key as 64 hex digits
#
# The blob is sealed with CRYPTPROTECT_LOCAL_MACHINE, so any account on THIS
# Windows install can unseal it; no admin rights needed. It only reads the
# file: nothing touches the reader, the driver or Windows Hello.
#
# Run from the folder that holds the files:
#   powershell -ExecutionPolicy Bypass -File .\Unseal-GoodixKey.ps1

param(
    [string]$SealPath = (Join-Path ([Environment]::GetFolderPath('Desktop')) 'goodix-seal.bin'),
    [string]$OutPath  = (Join-Path ([Environment]::GetFolderPath('Desktop')) 'goodix-key.txt')
)

$ErrorActionPreference = 'Stop'

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class GoodixDpapi
{
    [StructLayout(LayoutKind.Sequential)]
    private struct DATA_BLOB
    {
        public int cbData;
        public IntPtr pbData;
    }

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern bool CryptUnprotectData(ref DATA_BLOB pDataIn, IntPtr ppszDataDescr,
        IntPtr pOptionalEntropy, IntPtr pvReserved, IntPtr pPromptStruct, int dwFlags,
        ref DATA_BLOB pDataOut);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr hMem);

    private const int CRYPTPROTECT_UI_FORBIDDEN = 0x1;

    // Returns the plaintext, or null with the Win32 error in 'error'.
    public static byte[] Unprotect(byte[] data, byte[] entropy, out int error)
    {
        error = 0;
        DATA_BLOB inBlob = new DATA_BLOB();
        DATA_BLOB entBlob = new DATA_BLOB();
        DATA_BLOB outBlob = new DATA_BLOB();
        GCHandle hData = GCHandle.Alloc(data, GCHandleType.Pinned);
        GCHandle hEnt = new GCHandle();
        IntPtr pEnt = IntPtr.Zero;
        try
        {
            inBlob.cbData = data.Length;
            inBlob.pbData = hData.AddrOfPinnedObject();
            if (entropy != null)
            {
                hEnt = GCHandle.Alloc(entropy, GCHandleType.Pinned);
                entBlob.cbData = entropy.Length;
                entBlob.pbData = hEnt.AddrOfPinnedObject();
                pEnt = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(DATA_BLOB)));
                Marshal.StructureToPtr(entBlob, pEnt, false);
            }
            if (!CryptUnprotectData(ref inBlob, IntPtr.Zero, pEnt, IntPtr.Zero, IntPtr.Zero,
                                    CRYPTPROTECT_UI_FORBIDDEN, ref outBlob))
            {
                error = Marshal.GetLastWin32Error();
                return null;
            }
            byte[] plain = new byte[outBlob.cbData];
            Marshal.Copy(outBlob.pbData, plain, 0, outBlob.cbData);
            return plain;
        }
        finally
        {
            if (outBlob.pbData != IntPtr.Zero)
            {
                byte[] zero = new byte[outBlob.cbData];
                Marshal.Copy(zero, 0, outBlob.pbData, outBlob.cbData);
                LocalFree(outBlob.pbData);
            }
            if (pEnt != IntPtr.Zero) Marshal.FreeHGlobal(pEnt);
            if (hEnt.IsAllocated) hEnt.Free();
            hData.Free();
        }
    }
}
'@

function Slice([byte[]]$a, [int]$start, [int]$count) {
    $r = New-Object byte[] $count
    [Array]::Copy($a, $start, $r, 0, $count)
    return ,$r
}

function ToHex([byte[]]$a) {
    return (($a | ForEach-Object { $_.ToString('x2') }) -join '')
}

Write-Host "Unseal-GoodixKey - recover the Goodix pairing key"
Write-Host "seal file : $SealPath"

if (-not (Test-Path -LiteralPath $SealPath)) {
    Write-Host "ERROR: $SealPath not found. Copy goodix-seal.bin from the Mac first." -ForegroundColor Red
    exit 1
}
[byte[]]$rec = [IO.File]::ReadAllBytes($SealPath)
Write-Host "size      : $($rec.Length) bytes"

$provider = [byte[]](0x01,0x00,0x00,0x00,0xD0,0x8C,0x9D,0xDF,0x01,0x15,0xD1,0x11,0x8C,0x7A,0x00,0xC0,0x4F,0xC2,0x97,0xEB)
if ($rec.Length -lt 64 -or (ToHex (Slice $rec 0 20)) -ne (ToHex $provider)) {
    Write-Host "ERROR: this is not a DPAPI blob. Re-save it with fpprobe --save-seal." -ForegroundColor Red
    exit 1
}

# Try the layout the driver uses first (blob + 8-byte entropy), then fallbacks.
$attempts = @(
    @{ Name = 'blob + 8-byte entropy'; Data = (Slice $rec 0 ($rec.Length - 8)); Entropy = (Slice $rec ($rec.Length - 8) 8) },
    @{ Name = 'blob, no entropy';      Data = (Slice $rec 0 ($rec.Length - 8)); Entropy = $null },
    @{ Name = 'whole file, no entropy'; Data = $rec;                            Entropy = $null }
)

$plain = $null
foreach ($a in $attempts) {
    $err = 0
    $p = [GoodixDpapi]::Unprotect($a.Data, $a.Entropy, [ref]$err)
    if ($null -ne $p) {
        Write-Host "unseal    : OK ($($a.Name))" -ForegroundColor Green
        $plain = $p
        break
    }
    Write-Host ("unseal    : failed with {0} (Win32 error 0x{1:X8})" -f $a.Name, $err)
}

if ($null -eq $plain) {
    Write-Host ""
    Write-Host "Could not unseal. Is this the same Windows install that paired the reader" -ForegroundColor Red
    Write-Host "(Windows Hello fingerprint working)? Send this window's text." -ForegroundColor Red
    exit 1
}

Write-Host "plaintext : $($plain.Length) bytes"
if ($plain.Length -ne 32) {
    Write-Host "WARNING: expected 32 bytes. Saved anyway; send this window's text (not the key file)." -ForegroundColor Yellow
}

$sha = [Security.Cryptography.SHA256]::Create()
$fpr = (ToHex $sha.ComputeHash($plain)).Substring(0, 16)
[IO.File]::WriteAllText($OutPath, (ToHex $plain) + "`n", [Text.Encoding]::ASCII)
[Array]::Clear($plain, 0, $plain.Length)

Write-Host "key fingerprint: $fpr (SHA-256 prefix; the key itself is not shown)"
Write-Host "saved     : $OutPath" -ForegroundColor Green
Write-Host ""
Write-Host "Next: copy goodix-key.txt to the Mac and run"
Write-Host "  ./fpprobe --check-key ~/Desktop/goodix-key.txt | tee ~/Desktop/fpprobe-check.txt"
Write-Host "Then delete goodix-key.txt here (and from any USB stick / cloud folder used)."
