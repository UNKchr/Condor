# Seguridad y Modelo de Amenazas — Condor

## 1. Uso Responsable

Condor está desarrollado exclusivamente con fines legítimos de ingeniería de sistemas, diagnóstico, depuración de DLLs propias, pruebas automatizadas y estudio de Windows Internals.

- No utilices Condor sobre procesos de terceros sin autorización explícita.
- Condor **no** implementa técnicas de evasión de antivirus/EDR, bypass de UAC, explotación de drivers kernel ni desactivación de protecciones del sistema operativo (PPL, PatchGuard, HVCI).

---

## 2. Invariantes de Seguridad Implementadas

### 2.1. Aislamiento de Memoria y `unsafe`
- Todos los crates de dominio, aplicación y GUI compilan con `#![forbid(unsafe_code)]`.
- Los lints del workspace deniegan `unsafe_op_in_unsafe_fn`, `clippy::undocumented_unsafe_blocks`, `clippy::unwrap_used`, `clippy::expect_used`, `clippy::panic`, `clippy::todo`, `clippy::unimplemented` y `unused_must_use`.
- Toda operación FFI en `injector-win32` valida punteros, longitudes, alineación (uso de `ptr::read_unaligned` al parsear buffers de tamaño variable como `TOKEN_PRIVILEGES`) y códigos de error antes de continuar.

### 2.2. Principio de Mínimo Privilegio
- **Enumeración:** solo solicita `PROCESS_QUERY_LIMITED_INFORMATION` (y `PROCESS_SYNCHRONIZE` con fallback si un ACL restringido lo deniega).
- **Inyección `LoadLibraryW`:** solo solicita `PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_CREATE_THREAD` (nunca `PROCESS_ALL_ACCESS`).
- **Consulta de token:** `query_current_privilege_level()` usa exclusivamente `TOKEN_QUERY` y no modifica privilegios del proceso.
- **Manifiesto de aplicación:** nivel de ejecución `asInvoker` (nunca fuerza elevación UAC innecesaria).

### 2.3. Validaciones Previas a la Inyección (*Parse, Don't Validate*)
Ninguna estrategia recibe una solicitud sin pasar por `validate_injection_request` (que construye el tipo sellado `ValidatedInjectionRequest`):
- **PID protegido:** rechaza el *System Idle Process* (`PID 0`) y la auto-inyección (`target_pid == injector_pid`).
- **Consistencia de proceso vivo:** valida `is_alive()`, coincidencia de PID del handle, derechos otorgados, arquitectura en vivo y `creation_time` (`GetProcessTimes`) para bloquear condiciones de carrera por reciclaje de PID.
- **Compatibilidad estricta de arquitectura:** exige coincidencia exacta entre inyector, proceso objetivo y cabecera COFF/Optional del PE (`x86`, `x64`, `ARM64`).
- **Validación estructural PE32/PE32+:** verifica firmas `MZ` y `PE\0\0`, consistencia máquina vs formato PE32/PE32+, bandera `IMAGE_FILE_EXECUTABLE_IMAGE`, bandera `IMAGE_FILE_DLL`, subsistema user-mode (`WindowsGui` o `WindowsCui`, rechazando drivers `Native` o imágenes `EFI`), `SizeOfHeaders`, `SizeOfImage` y límites de todas las secciones respecto al tamaño real del archivo en disco.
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

- **Rutas UNC/SMB (`\\server\share\payload.dll`):** actualmente están permitidas si cumplen formato servidor/recurso válido. Cargar una DLL desde un recurso SMB mantiene el *Windows Loader Lock* durante I/O de red y puede exponer autenticación NTLM si la ruta proviene de una fuente no confiable. Se contempla política de advertencia/opt-in explícito en la siguiente iteración.
- **Ensamblados `.NET` puros (`ILONLY`):** Condor detecta e indica el encabezado CLR (`CLR/.NET`) en la UI, pero no bloquea aún ensamblados 100% IL sin punto de entrada nativo.
- **Verificación de integridad entre inspección e inyección:** existe una ventana TOCTOU en disco entre `InspectDll` e `Inject` si un tercero modifica el archivo DLL; está prevista la verificación por hash SHA-256 en Fase B.

---

## 4. Reporte de Vulnerabilidades

Si encuentras un bug de seguridad, una condición de carrera en FFI, un posible *Undefined Behavior* o una falla de validación, abre un issue privado o contacta a los mantenedores con:
1. Pasos mínimos de reproducción (incluyendo arquitectura y versión de Windows).
2. Archivo y línea involucrados.
3. Prueba de concepto o test de regresión sugerido.
