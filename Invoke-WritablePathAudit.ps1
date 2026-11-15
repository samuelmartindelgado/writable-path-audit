#Requires -Version 5.1
<#
.SYNOPSIS
    Auditoría de rutas escribibles por usuarios sin privilegios (SOLO LECTURA).

.DESCRIPTION
    Detecta binarios, carpetas, servicios, tareas programadas y entradas del PATH
    que un usuario sin privilegios podría modificar para escalar a administrador
    o SYSTEM. No modifica ningún permiso, servicio ni tarea del sistema.

.PARAMETER OutputPath
    Carpeta donde se escribirán findings.json y report.html. Si no se indica,
    el resultado solo se muestra por consola.

.PARAMETER AsJson
    Muestra los hallazgos en formato JSON por la salida estándar.

.PARAMETER IncludeScheduledTasks
    Analiza también las tareas programadas. Activado por defecto.

.EXAMPLE
    ./Invoke-WritablePathAudit.ps1

.EXAMPLE
    ./Invoke-WritablePathAudit.ps1 -OutputPath C:\Informes\auditoria -AsJson

.OUTPUTS
    Código de salida: 0 sin hallazgos, 1 hallazgos de severidad Media, 2 algún hallazgo de severidad Alta.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$OutputPath,

    [Parameter(Mandatory = $false)]
    [switch]$AsJson,

    [Parameter(Mandatory = $false)]
    [bool]$IncludeScheduledTasks = $true
)

$ErrorActionPreference = 'Stop'

$modulePath = Join-Path -Path $PSScriptRoot -ChildPath 'lib\WritablePathAudit.psm1'
if (-not (Test-Path -LiteralPath $modulePath)) {
    throw "No se encuentra el módulo de auditoría: $modulePath"
}

Import-Module -Name $modulePath -Force -ErrorAction Stop

$findings = @()

Write-Verbose 'Analizando servicios de Windows...'
$findings += @(Get-ServiceFindings)

if ($IncludeScheduledTasks) {
    Write-Verbose 'Analizando tareas programadas...'
    $findings += @(Get-ScheduledTaskFindings)
}

Write-Verbose 'Analizando el PATH de máquina...'
$findings += @(Get-PathFindings)

$altaCount = @($findings | Where-Object { $_.Severidad -eq 'Alta' }).Count
$mediaCount = @($findings | Where-Object { $_.Severidad -eq 'Media' }).Count
$total = $findings.Count

if ($AsJson) {
    $parts = foreach ($finding in $findings) {
        ConvertTo-Json -InputObject $finding -Depth 5
    }

    if ($findings.Count -eq 0) {
        $jsonText = '[]'
    }
    else {
        $jsonText = '[' + "`r`n" + ($parts -join (',' + "`r`n")) + "`r`n" + ']'
    }

    Write-Output $jsonText
}
else {
    Write-Host ''
    Write-Host '=== Auditoría de rutas escribibles (solo lectura) ===' -ForegroundColor Cyan
    Write-Host ("Equipo: {0} | Fecha: {1}" -f $env:COMPUTERNAME, (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))
    Write-Host ''

    if ($total -eq 0) {
        Write-Host 'Sin hallazgos: no se han detectado rutas escribibles por usuarios sin privilegios.' -ForegroundColor Green
    }
    else {
        $table = $findings |
            Select-Object Severidad, Categoria, Nombre, Ruta |
            Format-Table -AutoSize |
            Out-String -Width 300
        Write-Host $table
    }

    Write-Host ("Total: {0} | Alta: {1} | Media: {2}" -f $total, $altaCount, $mediaCount)
}

$outDir = $null
if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
    if ([System.IO.Path]::IsPathRooted($OutputPath)) {
        $outDir = $OutputPath
    }
    else {
        $outDir = Join-Path -Path (Get-Location).Path -ChildPath $OutputPath
    }

    $outDir = [System.IO.Path]::GetFullPath($outDir)

    if (-not (Test-Path -LiteralPath $outDir)) {
        New-Item -ItemType Directory -Path $outDir -Force | Out-Null
    }

    $parts = foreach ($finding in $findings) {
        ConvertTo-Json -InputObject $finding -Depth 5
    }

    if ($findings.Count -eq 0) {
        $jsonText = '[]'
    }
    else {
        $jsonText = '[' + "`r`n" + ($parts -join (',' + "`r`n")) + "`r`n" + ']'
    }

    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $jsonFile = Join-Path -Path $outDir -ChildPath 'findings.json'
    [System.IO.File]::WriteAllText($jsonFile, $jsonText, $utf8)

    $htmlFile = Join-Path -Path $outDir -ChildPath 'report.html'
    ConvertTo-FindingsHtml -Findings $findings -Path $htmlFile | Out-Null

    if (-not $AsJson) {
        Write-Host ''
        Write-Host "Informes guardados en: $outDir" -ForegroundColor Cyan
        Write-Host " - findings.json"
        Write-Host " - report.html"
    }
}

if ($altaCount -gt 0) {
    exit 2
}
elseif ($mediaCount -gt 0) {
    exit 1
}
else {
    exit 0
}
