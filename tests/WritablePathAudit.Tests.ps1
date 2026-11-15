#Requires -Version 5.1
<#
    Pruebas Pester 5+ del módulo WritablePathAudit.
    Se usan SIDs (SecurityIdentifier) y nunca nombres de grupos en inglés, porque
    los nombres locales cambian según el idioma de Windows.
#>

BeforeAll {
    $modulePath = Join-Path -Path $PSScriptRoot -ChildPath '..\lib\WritablePathAudit.psm1'
    $modulePath = [System.IO.Path]::GetFullPath($modulePath)
    Import-Module -Name $modulePath -Force

    # Identidades por SID: nunca por nombre, para funcionar en Windows en cualquier idioma.
    $script:AdminsSid = (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')).Value
    $script:UsersSid = (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')).Value
    $script:CurrentUserSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value

    function Invoke-Icacls {
        param([string[]]$Arguments)

        $output = & icacls.exe @Arguments 2>&1
        if ($LASTEXITCODE -ne 0) {
            throw "icacls falló con los argumentos [$($Arguments -join ' ')]: $output"
        }
    }

    function New-TestFolder {
        param([string]$Path)

        New-Item -ItemType Directory -Path $Path -Force | Out-Null

        # Se quita la herencia y se deja solo Administradores con control total.
        Invoke-Icacls -Arguments @($Path, '/inheritance:r', '/grant:r', "*$($script:AdminsSid):(OI)(CI)F")
    }

    function Add-TestAce {
        param(
            [string]$Path,
            [string]$Sid,
            [string]$Rights
        )

        Invoke-Icacls -Arguments @($Path, '/grant', "*${Sid}:$Rights")
    }

    function Restore-TestFolder {
        param([string]$Path)

        # Devuelve el control total al usuario que ejecuta las pruebas para que
        # Pester pueda borrar las carpetas temporales al terminar.
        Invoke-Icacls -Arguments @($Path, '/grant:r', "*$($script:CurrentUserSid):(OI)(CI)F")
    }
}

Describe 'Get-ExecutablePath' {
    It 'extrae la ruta entre comillas y descarta los argumentos' {
        Get-ExecutablePath -CommandLine '"C:\Program Files\A\b.exe" -k x' |
            Should -Be 'C:\Program Files\A\b.exe'
    }

    It 'extrae la ruta sin comillas hasta .exe' {
        Get-ExecutablePath -CommandLine 'C:\Program Files\A\b.exe -k' |
            Should -Be 'C:\Program Files\A\b.exe'
    }

    It 'expande variables de entorno' {
        $expected = [Environment]::ExpandEnvironmentVariables('%SystemRoot%\system32\svchost.exe')
        Get-ExecutablePath -CommandLine '%SystemRoot%\system32\svchost.exe -k netsvcs' |
            Should -Be $expected
    }

    It 'devuelve $null cuando la cadena está vacía' {
        $result = Get-ExecutablePath -CommandLine ''
        Should -BeNullOrEmpty -ActualValue $result
    }
}

Describe 'Test-UnquotedServicePath' {
    It 'detecta una ruta con espacios y sin comillas' {
        Test-UnquotedServicePath -PathName 'C:\Program Files\A\b.exe -k' | Should -BeTrue
    }

    It 'ignora una ruta entrecomillada' {
        Test-UnquotedServicePath -PathName '"C:\Program Files\A\b.exe" -k' | Should -BeFalse
    }

    It 'ignora una ruta bajo C:\Windows aunque tenga espacios' {
        Test-UnquotedServicePath -PathName 'C:\Windows\Carpeta Con Espacios\b.exe' | Should -BeFalse
    }

    It 'ignora una ruta sin espacios' {
        Test-UnquotedServicePath -PathName 'C:\Apps\Demo\b.exe -k' | Should -BeFalse
    }
}

Describe 'Test-NonAdminWritable' {
    AfterEach {
        $folders = @(Get-ChildItem -LiteralPath $TestDrive -Directory -ErrorAction SilentlyContinue)
        foreach ($folder in $folders) {
            try {
                Restore-TestFolder -Path $folder.FullName
            }
            catch {
                Write-Verbose "No se pudo restaurar la ACL de $($folder.FullName): $_"
            }
        }
    }

    It 'devuelve $false si solo Administradores tienen control total' {
        $folder = Join-Path $TestDrive ('solo-admins-' + [guid]::NewGuid().ToString('N'))
        New-TestFolder -Path $folder

        Test-NonAdminWritable -Path $folder | Should -BeFalse
    }

    It 'devuelve $true si el grupo Users puede modificar' {
        $folder = Join-Path $TestDrive ('usuarios-modify-' + [guid]::NewGuid().ToString('N'))
        New-TestFolder -Path $folder
        Add-TestAce -Path $folder -Sid $script:UsersSid -Rights '(OI)(CI)M'

        Test-NonAdminWritable -Path $folder | Should -BeTrue
    }

    It 'devuelve $true para un archivo inexistente dentro de una carpeta escribible' {
        $folder = Join-Path $TestDrive ('archivo-inexistente-' + [guid]::NewGuid().ToString('N'))
        New-TestFolder -Path $folder
        Add-TestAce -Path $folder -Sid $script:UsersSid -Rights '(OI)(CI)M'
        $missing = Join-Path $folder 'no-existe.exe'

        Test-NonAdminWritable -Path $missing | Should -BeTrue
    }

    It 'devuelve $false si Users solo puede crear subcarpetas (como en C:\ por defecto)' {
        $folder = Join-Path $TestDrive ('solo-subcarpetas-' + [guid]::NewGuid().ToString('N'))
        New-TestFolder -Path $folder
        Add-TestAce -Path $folder -Sid $script:UsersSid -Rights '(AD)'

        Test-NonAdminWritable -Path $folder | Should -BeFalse
    }

    It 'ignora una regla que solo se hereda a lo de dentro (InheritOnly)' {
        $folder = Join-Path $TestDrive ('solo-herencia-' + [guid]::NewGuid().ToString('N'))
        New-TestFolder -Path $folder
        Add-TestAce -Path $folder -Sid $script:UsersSid -Rights '(OI)(CI)(IO)M'

        Test-NonAdminWritable -Path $folder | Should -BeFalse
    }
}

Describe 'Get-ServiceFindings' {
    It 'se ejecuta sin lanzar excepciones' {
        { Get-ServiceFindings | Out-Null } | Should -Not -Throw
    }

    It 'devuelve hallazgos con las propiedades esperadas' {
        $results = @(Get-ServiceFindings)

        foreach ($finding in $results) {
            $finding.PSObject.Properties.Name | Should -Contain 'Categoria'
            $finding.PSObject.Properties.Name | Should -Contain 'Severidad'
            $finding.PSObject.Properties.Name | Should -Contain 'Nombre'
            $finding.PSObject.Properties.Name | Should -Contain 'Ruta'
            $finding.PSObject.Properties.Name | Should -Contain 'Detalle'
            $finding.PSObject.Properties.Name | Should -Contain 'Solucion'
            @('Alta', 'Media') | Should -Contain $finding.Severidad
        }
    }
}

Describe 'Get-ScheduledTaskFindings' {
    It 'se ejecuta sin lanzar excepciones' {
        { Get-ScheduledTaskFindings | Out-Null } | Should -Not -Throw
    }

    It 'devuelve hallazgos con las propiedades esperadas' {
        $results = @(Get-ScheduledTaskFindings)

        foreach ($finding in $results) {
            $finding.PSObject.Properties.Name | Should -Contain 'Categoria'
            $finding.PSObject.Properties.Name | Should -Contain 'Severidad'
            $finding.PSObject.Properties.Name | Should -Contain 'Nombre'
            $finding.PSObject.Properties.Name | Should -Contain 'Ruta'
            $finding.PSObject.Properties.Name | Should -Contain 'Detalle'
            $finding.PSObject.Properties.Name | Should -Contain 'Solucion'
            @('Alta', 'Media') | Should -Contain $finding.Severidad
        }
    }
}

Describe 'Get-PathFindings' {
    It 'se ejecuta sin lanzar excepciones' {
        { Get-PathFindings | Out-Null } | Should -Not -Throw
    }

    It 'devuelve hallazgos con las propiedades esperadas' {
        $results = @(Get-PathFindings)

        foreach ($finding in $results) {
            $finding.PSObject.Properties.Name | Should -Contain 'Categoria'
            $finding.PSObject.Properties.Name | Should -Contain 'Severidad'
            $finding.PSObject.Properties.Name | Should -Contain 'Nombre'
            $finding.PSObject.Properties.Name | Should -Contain 'Ruta'
            $finding.PSObject.Properties.Name | Should -Contain 'Detalle'
            $finding.PSObject.Properties.Name | Should -Contain 'Solucion'
            @('Alta', 'Media') | Should -Contain $finding.Severidad
        }
    }
}

Describe 'ConvertTo-FindingsHtml' {
    It 'genera un informe con el nombre del equipo y el mensaje sin hallazgos' {
        $reportPath = Join-Path $TestDrive 'report-sin-hallazgos.html'

        ConvertTo-FindingsHtml -Findings @() -Path $reportPath | Out-Null

        Test-Path -LiteralPath $reportPath | Should -BeTrue
        $html = Get-Content -LiteralPath $reportPath -Raw
        $html | Should -Match ([regex]::Escape($env:COMPUTERNAME))
        $html | Should -Match 'Sin hallazgos'
    }

    It 'incluye la severidad de los hallazgos recibidos' {
        $finding = [pscustomobject]@{
            Categoria = 'Prueba'
            Severidad = 'Alta'
            Nombre    = 'ServicioDemo'
            Ruta      = 'C:\Apps\Demo\servicio.exe'
            Detalle   = 'Detalle de prueba'
            Solucion  = 'icacls "C:\Apps\Demo" /inheritance:r'
        }
        $reportPath = Join-Path $TestDrive 'report-con-hallazgos.html'

        ConvertTo-FindingsHtml -Findings @($finding) -Path $reportPath | Out-Null

        $html = Get-Content -LiteralPath $reportPath -Raw
        $html | Should -Match 'Alta'
        $html | Should -Match ([regex]::Escape('C:\Apps\Demo\servicio.exe'))
        $html | Should -Not -Match 'Sin hallazgos'
    }
}
