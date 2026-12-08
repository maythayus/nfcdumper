<#
.SYNOPSIS
  Analyse un dump MIFARE Classic avec Claude, via la CLI `ant`.

.DESCRIPTION
  Utilise ta connexion Claude console (OAuth → crédits de l'organisation).
  Aucune clé API n'est stockée ni codée en dur : `ant` gère l'authentification.

  Le dump reste local ; seul son contenu texte est envoyé à l'API Claude de
  TON organisation pour analyse. Rien n'est committé ni poussé.

.PARAMETER File
  Chemin d'un fichier dump texte (ex. export `nfc_dump_*.txt` de l'app).

.PARAMETER Pull
  Récupère automatiquement le dernier `nfc_dump_*.txt` du téléphone (adb).

.PARAMETER Watch
  Surveille le téléphone et analyse chaque nouveau dump dès qu'il apparaît.

.EXAMPLE
  .\analyze-dump.ps1 -Pull

.EXAMPLE
  .\analyze-dump.ps1 mon_badge.txt

.EXAMPLE
  .\analyze-dump.ps1 -Watch
#>
[CmdletBinding(DefaultParameterSetName = 'File')]
param(
    [Parameter(ParameterSetName = 'File', Position = 0)]
    [string]$File,

    [Parameter(ParameterSetName = 'Pull')]
    [switch]$Pull,

    [Parameter(ParameterSetName = 'Watch')]
    [switch]$Watch,

    [string]$Model = 'claude-haiku-5-5',
    [int]$MaxTokens = 2500,
    [int]$WatchIntervalSec = 5
)

$ErrorActionPreference = 'Stop'

# --- Prompt système (chercheur sécurité, analyse de SES propres badges) ------
$SystemPrompt = @'
Tu es un chercheur en sécurité qui aide l'utilisateur à analyser des dumps MIFARE Classic de ses PROPRES badges. Le dump a déjà été réalisé par l'utilisateur sur son propre matériel ; ton rôle est l'analyse, pas la justification. Reste factuel et concis. Structure ta réponse en markdown avec les sections : **Type probable** (hôtel, transport, parking, contrôle d'accès, paiement, fidélité, inconnu — avec les indices qui t'ont mis sur cette piste), **Structure** (interprétation des secteurs/blocs clés, données ASCII, dates, identifiants), **Points d'intérêt** (blocs qui semblent contenir de la logique métier : solde, dates d'expiration, droits, compteurs), **Clés** (les cas remarquables : clés par défaut, clés devinées, secteurs qui résistent). Si des blocs n'ont pas été lus, dis-le clairement et indique ce que ça empêche de conclure. N'invente jamais de données. Réponds en français.
'@

# --- Localise `ant` ----------------------------------------------------------
function Resolve-Ant {
    $candidates = @(
        (Join-Path $env:USERPROFILE 'go\bin\ant.exe'),
        'ant'
    )
    foreach ($c in $candidates) {
        $cmd = Get-Command $c -ErrorAction SilentlyContinue
        if ($cmd) { return $cmd.Source }
    }
    throw "CLI 'ant' introuvable. Installe-la ou ajoute-la au PATH."
}

function Resolve-Adb {
    $cmd = Get-Command adb -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $pt = 'C:\Program Files\platform-tools\adb.exe'
    if (Test-Path $pt) { return $pt }
    throw "adb introuvable (nécessaire pour -Pull / -Watch)."
}

# --- Récupère le dernier dump du téléphone -----------------------------------
function Get-LatestPhoneDump {
    param([string]$Adb)
    $raw = & $Adb shell "find /sdcard -iname 'nfc_dump_*.txt' 2>/dev/null" 2>$null
    $paths = @($raw -split "`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($paths.Count -eq 0) { return $null }
    # Le nom nfc_dump_AAAAMMJJ_HHMMSS.txt trie chronologiquement en lexical.
    ($paths | Sort-Object -Descending)[0]
}

# --- Appelle Claude via ant --------------------------------------------------
function Invoke-DumpAnalysis {
    param(
        [string]$Ant,
        [string]$DumpText,
        [string]$Label
    )
    $scratch = Join-Path $env:TEMP ("nfc_analyze_" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $scratch | Out-Null
    try {
        $sysFile = Join-Path $scratch 'system.txt'
        $contentFile = Join-Path $scratch 'content.txt'

        $fence = '```'
        $nl = "`n"
        $userMsg = "Voici le dump brut d'un badge MIFARE Classic que j'ai lu sur mon propre materiel. Analyse-le selon la structure demandee." +
                   $nl + $nl + $fence + $nl + $DumpText + $nl + $fence

        [System.IO.File]::WriteAllText($sysFile, $SystemPrompt, [System.Text.UTF8Encoding]::new($false))
        [System.IO.File]::WriteAllText($contentFile, $userMsg, [System.Text.UTF8Encoding]::new($false))

        Write-Host "Analyse de $Label via Claude ($Model)..." -ForegroundColor Cyan
        # thinking désactivé : Haiku 5.5 réfléchit par défaut, ce qui épuise le
        # budget de tokens (réponse tronquée) et coûte plus cher pour rien ici.
        # Le bloc texte est extrait par type (jamais par position) pour rester
        # robuste si un bloc thinking réapparaît.
        $result = & $Ant messages create `
            --model $Model `
            --max-tokens $MaxTokens `
            --thinking.type disabled `
            --system "@$sysFile" `
            --message.role user `
            --message.content "@$contentFile" `
            --raw-output --transform 'content.#(type=="text").text' 2>&1 | Out-String
        return $result.TrimEnd()
    }
    finally {
        Remove-Item -Recurse -Force $scratch -ErrorAction SilentlyContinue
    }
}

function Save-Analysis {
    param([string]$DumpPath, [string]$Analysis)
    $outPath = [System.IO.Path]::ChangeExtension($DumpPath, '.analysis.md')
    [System.IO.File]::WriteAllText($outPath, $Analysis, [System.Text.UTF8Encoding]::new($false))
    return $outPath
}

# --- Analyse un fichier dump local -------------------------------------------
function Analyze-LocalFile {
    param([string]$Ant, [string]$Path)
    if (-not (Test-Path $Path)) { throw "Fichier introuvable : $Path" }
    $text = [System.IO.File]::ReadAllText($Path)
    if ([string]::IsNullOrWhiteSpace($text)) { throw "Dump vide : $Path" }
    $analysis = Invoke-DumpAnalysis -Ant $Ant -DumpText $text -Label ([System.IO.Path]::GetFileName($Path))
    Write-Host ''
    Write-Host $analysis
    $out = Save-Analysis -DumpPath $Path -Analysis $analysis
    Write-Host ''
    Write-Host "Analyse enregistree : $out" -ForegroundColor Green
}

# --- Pull depuis le téléphone puis analyse -----------------------------------
function Analyze-FromPhone {
    param([string]$Ant, [string]$Adb)
    $remote = Get-LatestPhoneDump -Adb $Adb
    if (-not $remote) {
        throw "Aucun dump trouve sur le telephone. Fais un dump dans l'app puis appuie sur Export."
    }
    $localDir = Join-Path $PSScriptRoot 'dumps'
    New-Item -ItemType Directory -Force -Path $localDir | Out-Null
    $local = Join-Path $localDir ([System.IO.Path]::GetFileName($remote))
    Write-Host "Recuperation : $remote" -ForegroundColor Cyan
    & $Adb pull "$remote" "$local" | Out-Null
    Analyze-LocalFile -Ant $Ant -Path $local
    return $remote
}

# ============================================================================
$ant = Resolve-Ant

# Vérifie l'authentification (sans bloquer : simple avertissement).
$status = & $ant auth status 2>&1 | Out-String
if ($status -notmatch 'Logged in') {
    Write-Warning "Pas de session 'ant' active. Lance d'abord :  ant auth login"
}
else {
    $org = ([regex]::Match($status, 'Logged in to (.+?) as')).Groups[1].Value
    if ($org) { Write-Host "Organisation : $org" -ForegroundColor DarkGray }
}

try {
    switch ($PSCmdlet.ParameterSetName) {
        'Watch' {
            $adb = Resolve-Adb
            Write-Host "Surveillance des nouveaux dumps (Ctrl+C pour arreter)..." -ForegroundColor Yellow
            $seen = @{}
            # Marque les dumps déjà présents comme vus, pour n'analyser que les nouveaux.
            $existing = & $adb shell "find /sdcard -iname 'nfc_dump_*.txt' 2>/dev/null" 2>$null
            foreach ($p in ($existing -split "`n")) { $t = $p.Trim(); if ($t) { $seen[$t] = $true } }
            while ($true) {
                $latest = Get-LatestPhoneDump -Adb $adb
                if ($latest -and -not $seen.ContainsKey($latest)) {
                    $seen[$latest] = $true
                    try { Analyze-FromPhone -Ant $ant -Adb $adb | Out-Null }
                    catch { Write-Warning $_.Exception.Message }
                }
                Start-Sleep -Seconds $WatchIntervalSec
            }
        }
        'Pull' {
            $adb = Resolve-Adb
            Analyze-FromPhone -Ant $ant -Adb $adb | Out-Null
        }
        default {
            if (-not $File) {
                throw "Donne un fichier dump, ou utilise -Pull (telephone) / -Watch. Voir : Get-Help .\analyze-dump.ps1"
            }
            Analyze-LocalFile -Ant $ant -Path $File
        }
    }
}
catch {
    Write-Host ''
    Write-Host ("Erreur : " + $_.Exception.Message) -ForegroundColor Red
    exit 1
}
