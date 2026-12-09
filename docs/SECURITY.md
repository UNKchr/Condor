# Seguridad y Modelo de Amenazas — Condor

## 1. Uso Responsable

Condor está desarrollado exclusivamente con fines legítimos de ingeniería de sistemas, diagnóstico, depuración de DLLs propias, pruebas automatizadas y estudio de Windows Internals.

---

## 2. Invariantes de Seguridad Implementadas

### 2.1. Aislamiento de Memoria y `unsafe`
- Todos los crates de dominio, aplicación y GUI compilan con `#![forbid(unsafe_code)]`.
- Los lints del workspace deniegan `unsafe_op_in_unsafe_fn`, `clippy::undocumented_unsafe_blocks`, `clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic`, `clippy::todo`, `clippy::unimplemented` y `unused_must_use`.
- Toda operación FFI en `injector-win32` valida punteros, longitudes, alineación (uso de `ptr::read_unaligned` al parsear buffers de tamaño variable como `TOKEN_PRIVILEGES`) y códigos de error antes de continuar.

### 2.2. Principio de Mínimo Privilegio
- **Enumeración:** solo solicita `PROCESS_QUERY_LIMITED_INFORMATION` (y `PROCESS_SYNCHRONIZE` con fallback si un ACL restringido lo deniega), más una sonda rápida `probe_injectable` (`VM_OPERATION | VM_WRITE | CREATE_THREAD`) cerrada de inmediato vía `SafeHandle`.
- **Inyección `LoadLibraryW`:** solo solicita `PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_CREATE_THREAD` (nunca `PROCESS_ALL_ACCESS`).
- **Descarga de módulos (`FreeLibrary`):** solo solicita `PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_CREATE_THREAD` (sin derechos de escritura de memoria remota) y bloquea antes de abrir el proceso cualquier ejecutable `.exe` o DLL crítica del sistema (`ntdll.dll`, `kernel32.dll`, `kernelbase.dll`, `user32.dll`, `gdi32.dll`, `advapi32.dll`, `ucrtbase.dll`, `msvcrt.dll`, `sechost.dll`, `rpcrt4.dll`, `combase.dll`, `win32u.dll`).
- **Consulta de token:** `query_current_privilege_level()` usa exclusivamente `TOKEN_QUERY` y no modifica privilegios del proceso.
- **Manifiesto de aplicación:** nivel de ejecución `asInvoker` (nunca fuerza elevación UAC innecesaria; el relanzamiento elevado vía `ShellExecuteW("runas")` solo ocurre por acción explícita del usuario).

### 2.3. Validaciones Previas a la Inyección (*Parse, Don't Validate*)
Ninguna estrategia recibe una solicitud sin pasar por `validate_injection_request` (que construye el tipo sellado `ValidatedInjectionRequest`):
- **PID protegido e inyectabilidad:** rechaza el *System Idle Process* (`PID 0`), la auto-inyección (`target_pid == injector_pid`) y procesos marcados como inaccesibles o no inyectables (`!target.accessible || !target.injectable`).
- **Consistencia de proceso vivo:** valida `is_alive()`, coincidencia de PID del handle, derechos otorgados, arquitectura en vivo y `creation_time` (`GetProcessTimes`) tanto en inyección como en eyección para bloquear condiciones de carrera por reciclaje de PID.
- **Compatibilidad estricta de arquitectura:** exige coincidencia exacta entre inyector, proceso objetivo y cabecera COFF/Optional del PE (`x86`, `x64`, `ARM64`).
- **Validación estructural PE32/PE32+:** verifica firmas `MZ` y `PE\0\0`, consistencia máquina vs formato PE32/PE32+, bandera `IMAGE_FILE_EXECUTABLE_IMAGE`, bandera `IMAGE_FILE_DLL`, subsistema user-mode (`WindowsGui` o `WindowsCui`, rechazando drivers `Native` o imágenes `EFI`), `SizeOfHeaders`, `SizeOfImage`, límites de secciones respecto al tamaño real en disco, parsing acotado de *Import Table* (`MAX_IMPORT_DESCRIPTORS = 512`), detección de `CLR IL-Only` y cálculo SHA-256 por streaming.
- **Higiene estricta de rutas Windows (`path_rules`):**
  - Rechaza cadenas vacías, caracteres NUL incrustados (`\0`), directorios y rutas no absolutas tras canonicalización.
  - Rechaza espacios de nombres de dispositivos Win32 (`\\.\`, `\\?\PIPE\`, `\\?\GLOBALROOT\`, etc.).
  - Rechaza *NTFS Alternate Data Streams* (`foo.dll:stream`).
  - Rechaza nombres reservados de dispositivos DOS/consola (`CON`, `NUL`, `AUX`, `PRN`, `COM1`–`COM9`, `LPT1`–`LPT9`, `CONIN$`, `CONOUT$`).
  - Rechaza segmentos con espacios o puntos finales y segmentos `.` / `..` en rutas canónicas.
- **Timeouts acotados:** impone `100ms <= timeout <= 60s` y limita `WaitForSingleObject` estrictamente por debajo de `INFINITE` (`u32::MAX - 1`).

### 2.4. Prevención de Corrupción en el Proceso Destino
- Ante timeout o fallo de espera tras `CreateRemoteThread`, `RemoteAllocation::disarm()` evita liberar memoria remota aún en uso (*Remote UAF*).
- Si la verificación de módulo por snapshot no está disponible, `is_plausible_hmodule_low32` exige alineación a granularidad de 64 KiB (`0x10000`) para distinguir bases `HMODULE` válidas de códigos de excepción `NTSTATUS` (como `0xC000_0005` o `0xC000_0142`).

---

## 3. Limitaciones Conocidas (En Revisión para Fases Posteriores)

- **Rutas UNC/SMB (`\\server\share\payload.dll`):** actualmente están permitidas si cumplen formato servidor/recurso válido. Cargar una DLL desde un recurso SMB mantiene el *Windows Loader Lock* durante I/O de red y puede exponer autenticación NTLM si la ruta proviene de una fuente no confiable. Se contempla política de advertencia/opt-in explícito en una iteración futura.
- **Ensamblados `.NET` puros (`CLR IL-Only`):** Condor detecta `COMIMAGE_FLAGS_ILONLY` (`IMAGE_COR20_HEADER::Flags`) y muestra una advertencia visible en la tarjeta PE, aunque no bloquea su carga a nivel de dominio para no impedir diagnósticos sobre imágenes híbridas o pruebas controladas.
- **Ventana TOCTOU en disco entre inspección e inyección:** Condor calcula y muestra el hash **SHA-256** de la DLL en inspección y re-inspecciona el archivo al ejecutar `Inject`, pero no fija todavía un *pinning* obligatorio del hash inspeccionado frente a reemplazos concurrentes del archivo en disco antes de `LoadLibraryW`.

---

## 4. Reporte de Vulnerabilidades

Si encuentras un bug de seguridad, una condición de carrera en FFI, un posible *Undefined Behavior* o una falla de validación, abre un issue privado o contacta a los mantenedores con:
1. Pasos mínimos de reproducción (incluyendo arquitectura y versión de Windows).
2. Archivo y línea involucrados.
3. Prueba de concepto o test de regresión sugerido.
