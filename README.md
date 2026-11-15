# writable-path-audit

[![CI](https://github.com/samuelmartindelgado/writable-path-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/samuelmartindelgado/writable-path-audit/actions/workflows/ci.yml)

Herramienta de **solo lectura** para Windows que detecta rutas por las que un usuario sin privilegios podría convertirse en administrador o SYSTEM: binarios y carpetas que el sistema ejecuta con privilegios elevados pero que cualquier usuario puede modificar.

Compatible con **Windows PowerShell 5.1** y **PowerShell 7**. No usa módulos externos (solo los que vienen con Windows).

---

## ¿Qué problema detecta?

En Windows, los servicios y las tareas programadas se ejecutan con cuentas muy privilegiadas (SYSTEM, LOCAL SERVICE, Administradores). Si el ejecutable de ese servicio, la carpeta que lo contiene, o una carpeta intermedia de su ruta puede ser modificada por un usuario normal, ese usuario puede colocar su propio código en el lugar del legítimo y el sistema lo ejecutará con privilegios elevados.

Dicho de forma sencilla: **si un usuario cualquiera puede escribir donde el sistema va a buscar un programa que ejecuta como administrador, ese usuario ya es administrador de facto**.

Los dos casos clásicos son:

1. **Ruta de servicio sin comillas**: `C:\Program Files\Demo App\servicio.exe` sin comillas. Windows prueba primero `C:\Program.exe` y después `C:\Program Files\Demo.exe`, etc. Si alguna de esas carpetas intermedias es escribible, basta con dejar allí un ejecutable con el nombre adecuado.
2. **Permisos demasiado amplios**: una carpeta como `C:\Apps\Demo` con `Users: Modify` o `Everyone: FullControl`, donde vive un binario que ejecuta SYSTEM.

La herramienta revisa permisos efectivos (ACL) y los cruza con los servicios, tareas programadas y rutas de búsqueda del sistema.

## ¿Qué comprueba?

| Comprobación | Qué mira | Severidad |
| --- | --- | --- |
| `Servicio con ruta sin comillas` | `ImagePath` de servicios sin comillas y con espacios antes de `.exe` (se ignoran los que están bajo `C:\Windows\`) | Media, y **Alta** si alguna carpeta intermedia es escribible por usuarios sin privilegios |
| `Binario de servicio escribible` | Ejecutable del servicio con permiso de escritura para Everyone, Authenticated Users, Users o INTERACTIVE | Alta |
| `Carpeta de servicio escribible` | Carpeta que contiene el ejecutable del servicio, con permiso de escritura para esas identidades | Alta |
| `Binario de tarea programada escribible` | Ejecutable de tareas que corren como SYSTEM, LOCAL SERVICE, Administradores o con RunLevel Highest | Alta |
| `Carpeta de tarea programada escribible` | Carpeta del ejecutable de esas tareas | Media |
| `PATH del sistema escribible` | Directorios del PATH de máquina escribibles por usuarios sin privilegios (riesgo de secuestro de DLL o de binarios) | Alta |

Identidades evaluadas, siempre **por SID** (para que funcione en Windows en cualquier idioma):

| Identidad | SID |
| --- | --- |
| Everyone | `S-1-1-0` |
| Authenticated Users | `S-1-5-11` |
| Users | `S-1-5-32-545` |
| INTERACTIVE | `S-1-5-4` |

Derechos considerados: `Write`, `WriteData`/`CreateFiles`, `AppendData`/`CreateDirectories`, `Modify`, `FullControl`, `ChangePermissions` y `TakeOwnership`.

## Uso

```powershell
# Solo mostrar el resumen por consola
./Invoke-WritablePathAudit.ps1

# Generar findings.json y report.html en una carpeta
./Invoke-WritablePathAudit.ps1 -OutputPath .\salida\auditoria

# Salida JSON por la consola
./Invoke-WritablePathAudit.ps1 -AsJson

# Omitir el análisis de tareas programadas
./Invoke-WritablePathAudit.ps1 -IncludeScheduledTasks:$false
```

Parámetros:

| Parámetro | Tipo | Descripción |
| --- | --- | --- |
| `-OutputPath` | `string` (opcional) | Carpeta donde se escriben `findings.json` y `report.html`. Se crea si no existe. |
| `-AsJson` | `switch` (opcional) | Emite los hallazgos como JSON por la salida estándar. |
| `-IncludeScheduledTasks` | `bool` (por defecto `$true`) | Analiza también las tareas programadas. |

Código de salida:

| Código | Significado |
| --- | --- |
| `0` | Sin hallazgos |
| `1` | Hay al menos un hallazgo de severidad Media |
| `2` | Hay al menos un hallazgo de severidad Alta |

No requiere ser administrador, aunque algunos servicios o tareas pueden no ser legibles para un usuario normal; esos casos se omiten sin detener la auditoría.

## Ejemplo de salida (datos ficticios)

```text
=== Auditoría de rutas escribibles (solo lectura) ===
Equipo: PC-DEMO | Fecha: 2026-01-15 10:24:37

Severidad Categoria                            Nombre               Ruta
--------- ---------                            ------               ----
Alta      Binario de servicio escribible       DemoAgente           C:\Apps\Demo\agente.exe
Alta      Carpeta de servicio escribible       DemoAgente           C:\Apps\Demo
Media     Servicio con ruta sin comillas       DemoBackup           C:\Apps\Demo Backup\backup.exe -k
Alta      Binario de tarea programada escribible \Demo\Inventario     C:\Apps\Demo\herramienta.exe
Alta      PATH del sistema escribible          PATH de máquina      C:\Apps\Demo\bin

Total: 5 | Alta: 4 | Media: 1
Informes guardados en: C:\Informes\auditoria
 - findings.json
 - report.html
```

El informe HTML (`report.html`) es autónomo (CSS incrustado, sin JavaScript), muestra el nombre del equipo, la fecha, el recuento por severidad y una tabla con colores: **rojo** para Alta y **ámbar** para Media. Si no hay hallazgos, muestra un mensaje verde con el texto «Sin hallazgos».

## Cómo corregir

1. **Rutas sin comillas**: entrecomillar la ruta completa en el registro.

   ```text
   HKLM\SYSTEM\CurrentControlSet\Services\<nombre>\ImagePath =
       "C:\Apps\Demo Backup\backup.exe" -k
   ```

2. **Permisos demasiado amplios**: dejar solo Administradores, SYSTEM y, si el servicio lo necesita, la cuenta concreta con la que se ejecuta.

   ```powershell
   icacls "C:\Apps\Demo" /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F"
   ```

   > Ajusta la carpeta y añade la cuenta del servicio si no es SYSTEM. Revisa antes de aplicar: una ACL demasiado restrictiva puede impedir que el servicio arranque.

3. **PATH de máquina**: quitar del PATH cualquier carpeta que puedan escribir usuarios sin privilegios y mover esas herramientas a una ruta protegida (por ejemplo, `C:\Program Files`).

4. **Tareas programadas**: corregir los permisos del ejecutable y de su carpeta, o mover la tarea a una ruta protegida.

Después de corregir, vuelve a ejecutar la auditoría y confirma que el código de salida es `0`.

## Solo lectura

La herramienta **no modifica nada**: no cambia ACL, no toca el registro, no crea servicios ni tareas, y no escribe fuera de la carpeta indicada en `-OutputPath`. Únicamente lee servicios (`Win32_Service`), tareas programadas, el PATH de máquina y las ACL de los archivos implicados. Los comandos `icacls` que aparecen en el campo `Solucion` son sugerencias para el administrador, nunca se ejecutan.

## Pruebas

```powershell
Invoke-Pester ./tests -Output Detailed
```

Las pruebas cubren la extracción de rutas, la detección de rutas sin comillas, la evaluación de ACL (creando carpetas temporales y jugando con SIDs reales), la recolección de hallazgos y la generación del HTML. La CI las ejecuta en PowerShell 7 y en Windows PowerShell 5.1.

## Licencia

MIT. Consulta el archivo [LICENSE](LICENSE).

---

## English summary

**writable-path-audit** is a read-only Windows auditing tool that finds local privilege-escalation paths: service binaries, service/task folders, unquoted service paths and machine `PATH` directories that unprivileged users can modify. Any such location is a potential escalation to Administrator or SYSTEM.

It checks service `ImagePath` values (unquoted paths with spaces), filesystem ACLs of service and scheduled-task executables and their folders, and the machine `PATH`. Writability is evaluated by SID (`S-1-1-0`, `S-1-5-11`, `S-1-5-32-545`, `S-1-5-4`) so it works on Windows in any language. Findings are reported as High or Medium with a concrete remediation (`icacls` example or quoting `ImagePath`).

Usage: `./Invoke-WritablePathAudit.ps1 [-OutputPath <dir>] [-AsJson] [-IncludeScheduledTasks:$true]`. Exit codes: `0` no findings, `1` medium findings, `2` high findings. With `-OutputPath` it writes `findings.json` and a self-contained `report.html`.

Runs on Windows PowerShell 5.1 and PowerShell 7 with no external modules. It never changes ACLs, the registry, services or tasks — it only reads them. MIT licensed.
