<#
    WritablePathAudit.psm1
    Funciones de auditoría (SOLO LECTURA) para detectar rutas de las que un usuario
    sin privilegios podría aprovecharse para escalar a administrador o SYSTEM.
    Compatible con Windows PowerShell 5.1 y PowerShell 7.
#>

# Identidades sin privilegios que no deberían poder escribir en rutas de sistema.
$script:ActorSids = @(
    'S-1-1-0'      # Everyone
    'S-1-5-11'     # Authenticated Users
    'S-1-5-32-545' # Users
    'S-1-5-4'      # INTERACTIVE
)

# Derechos que permiten crear o sustituir archivos. Se usan los bits concretos de
# escritura: los derechos compuestos (Write, Modify, FullControl) incluyen también
# bits de lectura y provocarían falsos positivos.
# En un archivo basta con poder escribir o añadir datos; en una carpeta lo que
# importa es poder crear ARCHIVOS (crear subcarpetas no permite colocar un .exe ni
# una DLL en ella: por eso C:\ no cuenta como escribible con su ACL por defecto).
# Se añaden los bits genéricos GENERIC_ALL (0x10000000) y GENERIC_WRITE (0x40000000).
$script:FileWriteMask = [int]([System.Security.AccessControl.FileSystemRights]'WriteData, AppendData, ChangePermissions, TakeOwnership') -bor 0x10000000 -bor 0x40000000
$script:FolderWriteMask = [int]([System.Security.AccessControl.FileSystemRights]'CreateFiles, ChangePermissions, TakeOwnership') -bor 0x10000000 -bor 0x40000000

function New-AuditFinding {
    <#
    .SYNOPSIS
        Construye un objeto de hallazgo homogéneo.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$Categoria,
        [Parameter(Mandatory)][ValidateSet('Alta', 'Media')][string]$Severidad,
        [Parameter(Mandatory)][string]$Nombre,
        [Parameter(Mandatory)][string]$Ruta,
        [Parameter(Mandatory)][string]$Detalle,
        [Parameter(Mandatory)][string]$Solucion
    )

    [pscustomobject]@{
        Categoria = $Categoria
        Severidad = $Severidad
        Nombre    = $Nombre
        Ruta      = $Ruta
        Detalle   = $Detalle
        Solucion  = $Solucion
    }
}

function Get-AclFixCommand {
    <#
    .SYNOPSIS
        Devuelve un comando icacls de ejemplo que restringe la ruta a Administradores y SYSTEM.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$Path,
        [switch]$Folder
    )

    if ($Folder) {
        $inheritance = '(OI)(CI)'
    }
    else {
        $inheritance = ''
    }

    return 'icacls "{0}" /inheritance:r /grant:r "*S-1-5-32-544:{1}F" "*S-1-5-18:{1}F"' -f $Path, $inheritance
}

function Test-CachedWritable {
    <#
    .SYNOPSIS
        Envuelve Test-NonAdminWritable con una caché local para no repetir consultas de ACL.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][hashtable]$Cache,
        [Parameter(Mandatory)][string]$Path
    )

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return $false
    }

    $key = $Path.ToLowerInvariant()
    if ($Cache.ContainsKey($key)) {
        return [bool]$Cache[$key]
    }

    $value = Test-NonAdminWritable -Path $Path
    $Cache[$key] = $value
    return [bool]$value
}

function Get-UnquotedCandidateFolders {
    <#
    .SYNOPSIS
        Devuelve las carpetas intermedias en las que Windows buscaría un .exe al
        interpretar una ruta de servicio sin comillas.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)][string]$PathName
    )

    $expanded = $PathName
    try {
        $expanded = [Environment]::ExpandEnvironmentVariables($PathName)
    }
    catch {
        $expanded = $PathName
    }

    $expanded = $expanded.Trim()
    if ($expanded -notmatch '^[A-Za-z]:\\') {
        return @()
    }

    $index = $expanded.IndexOf('.exe', [System.StringComparison]::OrdinalIgnoreCase)
    if ($index -lt 0) {
        return @()
    }

    $prefix = $expanded.Substring(0, $index + 4)
    $parts = $prefix.Split('\')

    $folders = New-Object System.Collections.Generic.List[string]
    $current = $parts[0] + '\'
    [void]$folders.Add($current)

    for ($i = 1; $i -lt ($parts.Length - 1); $i++) {
        $current = $current + $parts[$i] + '\'
        [void]$folders.Add($current)
    }

    # La última carpeta es la del propio ejecutable: esa se evalúa aparte.
    if ($folders.Count -gt 0) {
        $folders.RemoveAt($folders.Count - 1)
    }

    return @($folders)
}

function Test-NonAdminWritable {
    <#
    .SYNOPSIS
        Indica si un usuario sin privilegios puede escribir en la ruta indicada.
    .DESCRIPTION
        Revisa la ACL (solo reglas Allow) buscando derechos de escritura para Everyone,
        Authenticated Users, Users o INTERACTIVE, comparando por SID. Si la ruta no
        existe se evalúa la carpeta padre existente más cercana.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$Path
    )

    if ([string]::IsNullOrWhiteSpace($Path)) {
        return $false
    }

    $expanded = $Path
    try {
        $expanded = [Environment]::ExpandEnvironmentVariables($Path)
    }
    catch {
        $expanded = $Path
    }

    $target = $null
    try {
        if (Test-Path -LiteralPath $expanded -ErrorAction Stop) {
            $target = (Get-Item -LiteralPath $expanded -Force -ErrorAction Stop).FullName
        }
    }
    catch {
        $target = $null
    }

    if (-not $target) {
        $candidate = $expanded
        while ($true) {
            $parent = $null
            try {
                $parent = Split-Path -Path $candidate -Parent -ErrorAction Stop
            }
            catch {
                return $false
            }

            if ([string]::IsNullOrWhiteSpace($parent) -or $parent -eq $candidate) {
                return $false
            }

            $candidate = $parent
            if (Test-Path -LiteralPath $candidate -ErrorAction SilentlyContinue) {
                $target = (Get-Item -LiteralPath $candidate -Force -ErrorAction SilentlyContinue).FullName
                break
            }
        }
    }

    if (-not $target) {
        return $false
    }

    $mask = $script:FileWriteMask
    if (Test-Path -LiteralPath $target -PathType Container -ErrorAction SilentlyContinue) {
        $mask = $script:FolderWriteMask
    }

    $acl = $null
    try {
        $acl = Get-Acl -LiteralPath $target -ErrorAction Stop
    }
    catch {
        return $false
    }

    $rules = @()
    try {
        $rules = @($acl.Access)
    }
    catch {
        return $false
    }

    foreach ($rule in $rules) {
        if ($null -eq $rule) {
            continue
        }

        if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
            continue
        }

        # Una regla InheritOnly solo se aplica a lo que hay dentro, no a la propia carpeta.
        if (($rule.PropagationFlags -band [System.Security.AccessControl.PropagationFlags]::InheritOnly) -ne 0) {
            continue
        }

        $sidValue = $null
        try {
            $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier])
            $sidValue = $sid.Value
        }
        catch {
            # Identidad no resoluble (SID huérfano): se ignora.
            continue
        }

        if ([string]::IsNullOrWhiteSpace($sidValue)) {
            continue
        }

        if ($script:ActorSids -notcontains $sidValue) {
            continue
        }

        $effective = 0
        try {
            $effective = [int]$rule.FileSystemRights -band $mask
        }
        catch {
            continue
        }

        if ($effective -ne 0) {
            return $true
        }
    }

    return $false
}

function Get-ExecutablePath {
    <#
    .SYNOPSIS
        Extrae la ruta del ejecutable de una línea de comandos.
    .DESCRIPTION
        Admite rutas entre comillas o sin comillas (hasta la primera aparición de
        ".exe"). Expande variables de entorno. Devuelve $null si no encuentra ruta.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][AllowNull()][AllowEmptyString()][string]$CommandLine
    )

    if ([string]::IsNullOrWhiteSpace($CommandLine)) {
        return $null
    }

    $command = $CommandLine.Trim()
    $result = $null

    if ($command.StartsWith('"')) {
        $end = $command.IndexOf('"', 1)
        if ($end -gt 1) {
            $result = $command.Substring(1, $end - 1)
        }
        else {
            $result = $command.Substring(1).TrimEnd('"')
        }
    }
    else {
        $index = $command.IndexOf('.exe', [System.StringComparison]::OrdinalIgnoreCase)
        if ($index -lt 0) {
            return $null
        }
        $result = $command.Substring(0, $index + 4)
    }

    if ([string]::IsNullOrWhiteSpace($result)) {
        return $null
    }

    try {
        $result = [Environment]::ExpandEnvironmentVariables($result)
    }
    catch {
        Write-Verbose "No se pudo expandir la ruta '$result': $_"
    }

    return $result.Trim()
}

function Test-UnquotedServicePath {
    <#
    .SYNOPSIS
        Indica si una ruta de servicio está sin comillas y contiene espacios.
    .DESCRIPTION
        Devuelve $true si la ruta no empieza por comillas, tiene un espacio antes de
        ".exe" y no está bajo C:\Windows\.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][AllowEmptyString()][string]$PathName
    )

    if ([string]::IsNullOrWhiteSpace($PathName)) {
        return $false
    }

    $value = $PathName.Trim()

    if ($value.StartsWith('"')) {
        return $false
    }

    $expanded = $value
    try {
        $expanded = [Environment]::ExpandEnvironmentVariables($value)
    }
    catch {
        $expanded = $value
    }

    if ($expanded.StartsWith('C:\Windows\', [System.StringComparison]::OrdinalIgnoreCase)) {
        return $false
    }

    $index = $expanded.IndexOf('.exe', [System.StringComparison]::OrdinalIgnoreCase)
    if ($index -lt 0) {
        return $false
    }

    $prefix = $expanded.Substring(0, $index)

    if ($prefix.Contains(' ')) {
        return $true
    }

    return $false
}

function Get-ServiceFindings {
    <#
    .SYNOPSIS
        Analiza los servicios de Windows en busca de rutas no entrecomilladas o
        ejecutables y carpetas escribibles por usuarios sin privilegios.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $services = @()
    try {
        $services = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)
    }
    catch {
        Write-Verbose "No se pudo consultar Win32_Service: $_"
        $services = @()
    }

    $cache = @{}

    foreach ($service in $services) {
        if ($null -eq $service) {
            continue
        }

        $pathName = $null
        try {
            $pathName = [string]$service.PathName
        }
        catch {
            continue
        }

        if ([string]::IsNullOrWhiteSpace($pathName)) {
            continue
        }

        $serviceName = [string]$service.Name
        $startName = [string]$service.StartName

        if (Test-UnquotedServicePath -PathName $pathName) {
            $candidates = @(Get-UnquotedCandidateFolders -PathName $pathName)
            $writable = @($candidates | Where-Object { Test-CachedWritable -Cache $cache -Path $_ })

            if ($writable.Count -gt 0) {
                $severity = 'Alta'
                $detalle = "El servicio '$serviceName' tiene la ruta sin comillas y con espacios ('$pathName'). Las carpetas intermedias $($writable -join ', ') son modificables por usuarios sin privilegios: podrían colocar un ejecutable con el nombre de un segmento de la ruta y ejecutarse con la cuenta del servicio ($startName)."
            }
            else {
                $severity = 'Media'
                $detalle = "El servicio '$serviceName' tiene la ruta sin comillas y con espacios ('$pathName'). Windows puede interpretar parte de la ruta como nombre de ejecutable; conviene entrecomillarla aunque las carpetas intermedias no sean escribibles hoy."
            }

            New-AuditFinding -Categoria 'Servicio con ruta sin comillas' -Severidad $severity `
                -Nombre $serviceName -Ruta $pathName -Detalle $detalle `
                -Solucion "Poner comillas a la ruta en HKLM\SYSTEM\CurrentControlSet\Services\$serviceName\ImagePath (por ejemplo: `"$pathName`")."
        }

        $executable = Get-ExecutablePath -CommandLine $pathName
        if ([string]::IsNullOrWhiteSpace($executable)) {
            continue
        }

        if (Test-CachedWritable -Cache $cache -Path $executable) {
            New-AuditFinding -Categoria 'Binario de servicio escribible' -Severidad 'Alta' `
                -Nombre $serviceName -Ruta $executable `
                -Detalle "El ejecutable del servicio '$serviceName' está en una ruta modificable por usuarios sin privilegios. Cualquier usuario podría sustituirlo por código propio y este se ejecutaría como $startName." `
                -Solucion (Get-AclFixCommand -Path $executable)
        }

        $folder = $null
        try {
            $folder = Split-Path -Path $executable -Parent -ErrorAction Stop
        }
        catch {
            $folder = $null
        }

        if (-not [string]::IsNullOrWhiteSpace($folder)) {
            if (Test-CachedWritable -Cache $cache -Path $folder) {
                New-AuditFinding -Categoria 'Carpeta de servicio escribible' -Severidad 'Alta' `
                    -Nombre $serviceName -Ruta $folder `
                    -Detalle "La carpeta '$folder', que contiene el ejecutable del servicio '$serviceName', es modificable por usuarios sin privilegios. Un usuario podría añadir o reemplazar archivos ejecutados como $startName." `
                    -Solucion (Get-AclFixCommand -Path $folder -Folder)
            }
        }
    }
}

function Get-ScheduledTaskFindings {
    <#
    .SYNOPSIS
        Analiza las tareas programadas que se ejecutan como SYSTEM, LOCAL SERVICE,
        Administradores o con RunLevel Highest y cuyos ejecutables son escribibles.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    if (-not (Get-Command -Name Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        return
    }

    $tasks = @()
    try {
        $tasks = @(Get-ScheduledTask -ErrorAction Stop)
    }
    catch {
        return
    }

    $privilegedSids = @('S-1-5-18', 'S-1-5-19', 'S-1-5-32-544')
    $privilegedNames = @(
        'SYSTEM', 'NT AUTHORITY\SYSTEM',
        'LOCAL SERVICE', 'NT AUTHORITY\LOCAL SERVICE',
        'Administrators', 'Administradores', 'Administrateurs', 'Administratoren'
    )

    $windowsFolder = $env:SystemRoot
    if ([string]::IsNullOrWhiteSpace($windowsFolder)) {
        $windowsFolder = 'C:\Windows'
    }
    $windowsPrefix = $windowsFolder.TrimEnd('\') + '\'

    $cache = @{}

    foreach ($task in $tasks) {
        if ($null -eq $task) {
            continue
        }

        $userId = ''
        $runLevel = ''
        try {
            $principal = $task.Principal
            if ($null -ne $principal) {
                $userId = [string]$principal.UserId
                $runLevel = [string]$principal.RunLevel
            }
        }
        catch {
            $userId = ''
            $runLevel = ''
        }

        $privileged = $false
        if (-not [string]::IsNullOrWhiteSpace($userId)) {
            if ($privilegedNames -contains $userId) {
                $privileged = $true
            }
            elseif ($privilegedSids -contains $userId.ToUpperInvariant()) {
                $privileged = $true
            }
            else {
                try {
                    $account = New-Object System.Security.Principal.NTAccount($userId)
                    $sid = $account.Translate([System.Security.Principal.SecurityIdentifier])
                    if ($privilegedSids -contains $sid.Value) {
                        $privileged = $true
                    }
                }
                catch {
                    Write-Verbose "No se pudo resolver la cuenta '$userId': $_"
                }
            }
        }

        if (-not $privileged -and $runLevel -eq 'Highest') {
            $privileged = $true
        }

        if (-not $privileged) {
            continue
        }

        $actions = @()
        try {
            $actions = @($task.Actions)
        }
        catch {
            continue
        }

        $taskName = [string]$task.TaskName
        $taskPath = [string]$task.TaskPath
        $fullTaskName = ($taskPath + $taskName).Trim()

        foreach ($action in $actions) {
            if ($null -eq $action) {
                continue
            }

            $execute = $null
            try {
                $execute = [string]$action.Execute
            }
            catch {
                continue
            }

            if ([string]::IsNullOrWhiteSpace($execute)) {
                continue
            }

            $executable = Get-ExecutablePath -CommandLine $execute
            if ([string]::IsNullOrWhiteSpace($executable)) {
                continue
            }

            if ($executable.StartsWith($windowsPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
                continue
            }

            if (Test-CachedWritable -Cache $cache -Path $executable) {
                New-AuditFinding -Categoria 'Binario de tarea programada escribible' -Severidad 'Alta' `
                    -Nombre $fullTaskName -Ruta $executable `
                    -Detalle "La tarea programada '$fullTaskName' se ejecuta como '$userId' (RunLevel: $runLevel) y su ejecutable está en una ruta modificable por usuarios sin privilegios. Un usuario podría sustituirlo por código propio con los privilegios de SYSTEM o Administradores." `
                    -Solucion (Get-AclFixCommand -Path $executable)
            }

            $folder = $null
            try {
                $folder = Split-Path -Path $executable -Parent -ErrorAction Stop
            }
            catch {
                $folder = $null
            }

            if (-not [string]::IsNullOrWhiteSpace($folder)) {
                if (Test-CachedWritable -Cache $cache -Path $folder) {
                    New-AuditFinding -Categoria 'Carpeta de tarea programada escribible' -Severidad 'Media' `
                        -Nombre $fullTaskName -Ruta $folder `
                        -Detalle "La carpeta '$folder', usada por la tarea programada '$fullTaskName' que se ejecuta como '$userId' (RunLevel: $runLevel), es modificable por usuarios sin privilegios. Podrían añadir archivos que la tarea cargue o ejecute." `
                        -Solucion (Get-AclFixCommand -Path $folder -Folder)
                }
            }
        }
    }
}

function Get-PathFindings {
    <#
    .SYNOPSIS
        Analiza los directorios del PATH de máquina escribibles por usuarios sin privilegios.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()

    $rawPath = $null
    try {
        $rawPath = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    }
    catch {
        $rawPath = $null
    }

    if ([string]::IsNullOrWhiteSpace($rawPath)) {
        return
    }

    $cache = @{}
    $seen = New-Object System.Collections.Generic.HashSet[string]

    foreach ($entry in $rawPath.Split(';')) {
        $folder = $entry.Trim().Trim('"')
        if ([string]::IsNullOrWhiteSpace($folder)) {
            continue
        }

        try {
            $folder = [Environment]::ExpandEnvironmentVariables($folder)
        }
        catch {
            Write-Verbose "No se pudo expandir la entrada del PATH '$folder': $_"
        }

        if (-not $seen.Add($folder.ToLowerInvariant())) {
            continue
        }

        if (-not (Test-Path -LiteralPath $folder -ErrorAction SilentlyContinue)) {
            continue
        }

        if (Test-CachedWritable -Cache $cache -Path $folder) {
            New-AuditFinding -Categoria 'PATH del sistema escribible' -Severidad 'Alta' `
                -Nombre 'PATH de máquina' -Ruta $folder `
                -Detalle "El directorio '$folder' pertenece al PATH de máquina y es modificable por usuarios sin privilegios. Un usuario podría dejar un ejecutable o una DLL con el nombre de una herramienta legítima y conseguir que se cargue con privilegios elevados (secuestro de DLL o de binarios)." `
                -Solucion (Get-AclFixCommand -Path $folder -Folder)
        }
    }
}

function ConvertTo-FindingsHtml {
    <#
    .SYNOPSIS
        Genera un informe HTML autónomo (CSS inline, sin JavaScript) con los hallazgos.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][AllowNull()][AllowEmptyCollection()][object[]]$Findings,
        [Parameter(Mandatory)][string]$Path
    )

    $list = @()
    if ($null -ne $Findings) {
        $list = @($Findings)
    }

    $altaCount = @($list | Where-Object { $_.Severidad -eq 'Alta' }).Count
    $mediaCount = @($list | Where-Object { $_.Severidad -eq 'Media' }).Count
    $total = $list.Count

    $equipo = $env:COMPUTERNAME
    if ([string]::IsNullOrWhiteSpace($equipo)) {
        $equipo = 'Equipo local'
    }
    $fecha = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')

    $rows = New-Object System.Text.StringBuilder
    foreach ($finding in $list) {
        $severity = [string]$finding.Severidad
        $cssClass = 'media'
        if ($severity -eq 'Alta') {
            $cssClass = 'alta'
        }

        [void]$rows.AppendLine('      <tr>')
        [void]$rows.AppendLine(('        <td><span class="pill {0}">{1}</span></td>' -f $cssClass, [System.Net.WebUtility]::HtmlEncode($severity)))
        [void]$rows.AppendLine(('        <td>{0}</td>' -f [System.Net.WebUtility]::HtmlEncode([string]$finding.Categoria)))
        [void]$rows.AppendLine(('        <td>{0}</td>' -f [System.Net.WebUtility]::HtmlEncode([string]$finding.Nombre)))
        [void]$rows.AppendLine(('        <td class="ruta">{0}</td>' -f [System.Net.WebUtility]::HtmlEncode([string]$finding.Ruta)))
        [void]$rows.AppendLine(('        <td>{0}</td>' -f [System.Net.WebUtility]::HtmlEncode([string]$finding.Detalle)))
        [void]$rows.AppendLine(('        <td class="solucion">{0}</td>' -f [System.Net.WebUtility]::HtmlEncode([string]$finding.Solucion)))
        [void]$rows.AppendLine('      </tr>')
    }

    $tableSection = ''
    $greenSection = ''
    if ($total -eq 0) {
        $greenSection = '    <p class="sin-hallazgos">Sin hallazgos: no se ha detectado ninguna ruta escribible por usuarios sin privilegios.</p>'
    }
    else {
        $tableSection = @"
    <table>
      <thead>
        <tr>
          <th>Severidad</th>
          <th>Categoría</th>
          <th>Nombre</th>
          <th>Ruta</th>
          <th>Detalle</th>
          <th>Solución</th>
        </tr>
      </thead>
      <tbody>
$($rows.ToString())      </tbody>
    </table>
"@
    }

    $html = @"
<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Auditoría de rutas escribibles - $([System.Net.WebUtility]::HtmlEncode($equipo))</title>
<style>
  :root { color-scheme: light; }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 24px;
    font-family: "Segoe UI", Tahoma, Verdana, sans-serif;
    background: #f5f7fa;
    color: #1f2933;
    line-height: 1.45;
  }
  header {
    background: #102a43;
    color: #ffffff;
    padding: 24px 28px;
    border-radius: 10px;
    margin-bottom: 24px;
  }
  header h1 { margin: 0 0 8px; font-size: 1.6rem; }
  header p { margin: 4px 0; }
  .resumen { margin-top: 16px; }
  .badge {
    display: inline-block;
    padding: 4px 12px;
    margin-right: 8px;
    border-radius: 999px;
    font-weight: 600;
    font-size: 0.85rem;
  }
  .badge.total { background: #ffffff; color: #102a43; }
  .badge.alta { background: #b42318; color: #ffffff; }
  .badge.media { background: #f0a202; color: #1f2933; }
  table {
    width: 100%;
    border-collapse: collapse;
    background: #ffffff;
    border-radius: 10px;
    overflow: hidden;
    box-shadow: 0 1px 4px rgba(16, 42, 67, 0.15);
  }
  th, td {
    padding: 10px 12px;
    text-align: left;
    vertical-align: top;
    border-bottom: 1px solid #d9e2ec;
    font-size: 0.9rem;
  }
  th { background: #243b53; color: #ffffff; font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.03em; }
  tr:nth-child(even) td { background: #fbfcfd; }
  .pill {
    display: inline-block;
    padding: 2px 10px;
    border-radius: 999px;
    font-weight: 700;
    font-size: 0.78rem;
  }
  .pill.alta { background: #b42318; color: #ffffff; }
  .pill.media { background: #f0a202; color: #1f2933; }
  td.ruta { font-family: Consolas, "Courier New", monospace; word-break: break-all; }
  td.solucion { font-family: Consolas, "Courier New", monospace; font-size: 0.82rem; word-break: break-all; }
  .sin-hallazgos {
    background: #e3f9e5;
    color: #0b6b2f;
    border-left: 6px solid #2f9e44;
    padding: 18px 22px;
    border-radius: 8px;
    font-weight: 600;
  }
  footer { margin-top: 24px; color: #52606d; font-size: 0.8rem; }
</style>
</head>
<body>
  <header>
    <h1>Auditoría de rutas escribibles</h1>
    <p>Equipo: <strong>$([System.Net.WebUtility]::HtmlEncode($equipo))</strong></p>
    <p>Fecha: $([System.Net.WebUtility]::HtmlEncode($fecha))</p>
    <div class="resumen">
      <span class="badge total">Total: $total</span>
      <span class="badge alta">Alta: $altaCount</span>
      <span class="badge media">Media: $mediaCount</span>
    </div>
  </header>
  <main>
$greenSection$tableSection  </main>
  <footer>Informe generado en modo solo lectura. No se ha modificado ningún permiso, servicio ni tarea del sistema.</footer>
</body>
</html>
"@

    $fullPath = $Path
    if (-not [System.IO.Path]::IsPathRooted($fullPath)) {
        $fullPath = Join-Path -Path (Get-Location).Path -ChildPath $Path
    }
    $fullPath = [System.IO.Path]::GetFullPath($fullPath)

    $parent = Split-Path -Path $fullPath -Parent
    if (-not [string]::IsNullOrWhiteSpace($parent) -and -not (Test-Path -LiteralPath $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }

    $utf8 = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($fullPath, $html, $utf8)

    return $fullPath
}

Export-ModuleMember -Function @(
    'Test-NonAdminWritable',
    'Get-ExecutablePath',
    'Test-UnquotedServicePath',
    'Get-ServiceFindings',
    'Get-ScheduledTaskFindings',
    'Get-PathFindings',
    'ConvertTo-FindingsHtml'
)
