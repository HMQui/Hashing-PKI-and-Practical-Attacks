# ===================================================================
# BENCHMARK SCRIPT FOR LAB 4 (SHA-2 vs SHA-3)
# ===================================================================

# 1. CONFIGURATION
$N_Runs = 10            # Số lần chạy thống kê (để tính trung bình)
$RoundsPerRun = 5       # Số lần hash lặp lại trong 1 Run (để giảm sai số)
$WarmupRounds = 2       # Số lần chạy khởi động
$TempOutFile = ".\temp_hash.bin" # File output tạm (sẽ bị ghi đè liên tục)

# Danh sách thuật toán cần so sánh (SHA-2 vs SHA-3)
$AlgosToTest = @("sha256", "sha3-256", "sha512", "sha3-512")

# 2. INPUT TOOL PATH
$ToolPath = Read-Host -Prompt "Enter path to hash_tool.exe (e.g., .\build_gcc\hash_tool.exe)"
if (-not (Test-Path $ToolPath)) {
    Write-Host "ERROR: File not found at '$ToolPath'." -ForegroundColor Red
    return
}
Write-Host "Using tool: $ToolPath" -ForegroundColor Cyan

# 3. GENERATE DUMMY PAYLOADS (Auto-generate if missing)
# Gợi ý payload: 100MB (Standard) và 500MB (Heavy)
$Payloads = @(
    @{Name="100MB.bin"; Size=104857600},
    @{Name="500MB.bin"; Size=524288000},
    @{Name="2GB.bin";   Size=1073741824 * 2}
)

Write-Host "`n[SETUP] Checking Test Files..." -ForegroundColor Yellow
foreach ($p in $Payloads) {
    $fName = $p.Name
    $fSize = $p.Size
    if (-not (Test-Path $fName)) {
        Write-Host "  Generating $fName..." -NoNewline
        # Dùng fsutil của Windows để tạo file giả cực nhanh
        cmd /c fsutil file createnew $fName $fSize | Out-Null
        Write-Host " Done." -ForegroundColor Green
    } else {
        Write-Host "  Found $fName." -ForegroundColor Gray
    }
}

# 4. SELECT PAYLOAD
Write-Host "`nSelect payload to test:"
for ($i=0; $i -lt $Payloads.Count; $i++) {
    Write-Host "  $($i+1)) $($Payloads[$i].Name)"
}
$selIndex = Read-Host -Prompt "Enter number (e.g., 1)"

try {
    $idx = [int]$selIndex - 1
    if ($idx -ge 0 -and $idx -lt $Payloads.Count) {
        $SelectedFile = $Payloads[$idx].Name
        $SelectedSize = $Payloads[$idx].Size
    } else { throw "Invalid index" }
} catch {
    Write-Host "ERROR: Invalid selection." -ForegroundColor Red
    return
}

# 5. PREPARE CSV OUTPUT
$OutputDirectory = ".\results_lab4"
if (-not (Test-Path $OutputDirectory)) { New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null }
$OutputFilename = "benchmark_lab4_hash.csv"
$OutputFile = Join-Path -Path $OutputDirectory -ChildPath $OutputFilename

# Header CSV
if (-not (Test-Path $OutputFile)) {
    "Algorithm,Payload,PayloadSize_Bytes,RunID,TotalTime_ms,Throughput_MBps" | Out-File -FilePath $OutputFile -Encoding utf8
}

# ===================================================================
# 6. START BENCHMARK LOOP
# ===================================================================

foreach ($algo in $AlgosToTest) {
    Write-Host "`n--- BENCHMARKING ALGO: $algo ($SelectedFile) ---" -ForegroundColor Yellow
    Write-Host "Config: $N_Runs runs, $RoundsPerRun rounds per run."

    # --- Warm-up ---
    Write-Host "Warm-up..." -NoNewline
    for ($w = 0; $w -lt $WarmupRounds; $w++) {
        # Chạy lệnh hash, output ra file tạm (raw) để không tốn thời gian in ra màn hình
        & $ToolPath --in $SelectedFile --algo $algo --out $TempOutFile --encode raw | Out-Null
        Write-Host "." -NoNewline
    }
    Write-Host " Done."

    # --- Main Measurement ---
    for ($i = 1; $i -le $N_Runs; $i++) {
        Write-Host "  Run $i/$N_Runs... " -NoNewline
        
        $Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
        
        for ($j = 0; $j -lt $RoundsPerRun; $j++) {
            # Thực hiện Hash
            & $ToolPath --in $SelectedFile --algo $algo --out $TempOutFile --encode raw | Out-Null
        }
        
        $Stopwatch.Stop()
        $TotalTimeMs = $Stopwatch.Elapsed.TotalMilliseconds
        
        # Tính Throughput: (Size * Rounds) / Time
        # Lưu ý: 1 MB = 1048576 bytes (2^20)
        $TotalBytes = $SelectedSize * $RoundsPerRun
        $ThroughputMBps = ($TotalBytes / 1048576) / ($TotalTimeMs / 1000)

        $TimeFmt = "{0:N2}" -f $TotalTimeMs
        $SpeedFmt = "{0:N2}" -f $ThroughputMBps

        Write-Host "Time: ${TimeFmt}ms | Speed: ${SpeedFmt} MB/s" -ForegroundColor Cyan

        # Lưu vào CSV
        "$algo,$SelectedFile,$SelectedSize,$i,$TotalTimeMs,$ThroughputMBps" | Out-File -FilePath $OutputFile -Encoding utf8 -Append
    }
}

# ===================================================================
# 7. CLEANUP
# ===================================================================
if (Test-Path $TempOutFile) { Remove-Item $TempOutFile }

Write-Host "`n--------------------------------------------------"
Write-Host "Benchmark complete! Data saved to: $OutputFile" -ForegroundColor Green
Write-Host "Use Excel to open the CSV and draw 'Bar Chart' comparing Throughput."