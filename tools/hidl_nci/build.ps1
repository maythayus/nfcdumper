# Builds HidlNciTest.dex from HidlNciTest.java.
# Output: hidl_nci.dex (push to /data/local/tmp/ and run via app_process).
#
# Prerequisites: Android Studio installed (JBR + build-tools + platform-33 android.jar).

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $here

$javac = "C:\Program Files\Android\Android Studio\jbr\bin\javac.exe"
$androidJar = "C:\Users\MI_K4\AppData\Local\Android\Sdk\platforms\android-33\android.jar"
$d8 = "C:\Users\MI_K4\AppData\Local\Android\Sdk\build-tools\34.0.0\d8.bat"

foreach ($p in @($javac, $androidJar, $d8)) {
    if (-not (Test-Path $p)) { throw "Missing: $p" }
}

Remove-Item HidlNci*.class, hidl_nci.dex -ErrorAction SilentlyContinue

$appSources = @("HidlNciTest.java", "HidlNciRelay.java")
$stubSources = (Get-ChildItem "stubs\android\os\*.java" | ForEach-Object { $_.FullName })
$javacOut = & $javac -source 1.8 -target 1.8 -Xlint:-options -bootclasspath $androidJar -cp "stubs" @appSources @stubSources 2>&1
foreach ($line in $javacOut) { if ("$line" -match '^.*: error:') { throw "javac error: $line" } }

if (-not (Test-Path "HidlNciRelay.class")) { throw "Compile failed" }

$classes = (Get-ChildItem HidlNci*.class).FullName
$d8Out = & $d8 --min-api 30 --output . @classes 2>&1
foreach ($line in $d8Out) { if ("$line" -match 'Error:') { throw "d8 error: $line" } }

Move-Item -Force classes.dex hidl_nci.dex
Remove-Item HidlNci*.class
Write-Host ("Built hidl_nci.dex ({0} bytes)" -f (Get-Item hidl_nci.dex).Length)

# Also deposit into the Android app's assets so the APK can ship it.
$assetsDir = Join-Path $here "..\..\android\app\src\main\assets"
if (-not (Test-Path $assetsDir)) { New-Item -ItemType Directory -Path $assetsDir -Force | Out-Null }
Copy-Item -Force hidl_nci.dex (Join-Path $assetsDir "hidl_nci.dex")
Write-Host ("Copied to {0}" -f (Join-Path $assetsDir "hidl_nci.dex"))
