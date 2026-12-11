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
- **Enumeración:** solo solicita `PROCESS_QUERY_LIMITED_INFORMATION` (y `PROCESS_SYNCHRONIZE` con fallback si un ACL restringido lo deniega), más una sonda rápida `probe_injectable_for_arch` (`VM_OPERATION | VM_WRITE | CREATE_THREAD` cerrada de inmediato vía `SafeHandle`, junto con comprobación de inicialización de `kernel32.dll` de 32 bits en procesos WoW64).
- **Inyección `LoadLibraryW`:** solo solicita `PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_CREATE_THREAD` (nunca `PROCESS_ALL_ACCESS`). En objetivos WoW64 (`x64 → x86`), valida explícitamente que tanto la dirección remota del símbolo como el buffer UTF-16 entren en 32 bits (`<= u32::MAX`) y verifica `Architecture::X86` al abrir `SysWOW64\kernel32.dll`.
- **Descarga de módulos (`FreeLibrary`):** solo solicita `PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_CREATE_THREAD` (sin derechos de escritura remota), bloquea antes de abrir el proceso cualquier ejecutable `.exe`, DLL crítica del sistema (`ntdll`, `kernel32`, `kernelbase`, `user32`, `gdi32`, `advapi32`, `ucrtbase`, `msvcrt`, `sechost`, `rpcrt4`, `combase`, `win32u`, `wow64`, `wow64win`, `wow64cpu`, `wow64base`, `wow64con`) incluso disfrazada con rutas completas, comillas, `:stream`, puntos finales o stems sin `.dll`, y verifica en vivo contra `ModuleInspector::list_modules(pid)` que `base_address` pertenece realmente a un módulo mapeado no crítico antes de crear el hilo remoto.
- **Consulta de token:** `query_current_privilege_level()` usa exclusivamente `TOKEN_QUERY` y no modifica privilegios del proceso.
- **Manifiesto de aplicación:** nivel de ejecución `asInvoker` (nunca fuerza elevación UAC innecesaria; el relanzamiento elevado vía `ShellExecuteW("runas")` solo ocurre por acción explícita del usuario).

### 2.3. Validaciones Previas a la Inyección (*Parse, Don't Validate*)
Ninguna estrategia recibe una solicitud sin pasar por `validate_injection_request` (que construye el tipo sellado `ValidatedInjectionRequest`):
- **PID protegido e inyectabilidad:** rechaza el *System Idle Process* (`PID 0`), la auto-inyección (`target_pid == injector_pid`) y procesos marcados como inaccesibles o no inyectables (`!target.accessible || !target.injectable`, incluyendo procesos WoW64 `CREATE_SUSPENDED` sin inicializar).
- **Consistencia de proceso vivo y anti-reciclaje de PID:** valida `is_alive()`, coincidencia de PID del handle, derechos otorgados, arquitectura en vivo y `creation_time` (`GetProcessTimes`) en inyección, eyección, `WatchSession` (`PendingMatch` y `triggered`) y `TargetSelection` en GPUI.
- **Compatibilidad estricta de arquitectura:** exige `injector.can_inject_into(target)` (coincidencia nativa o `x64 → x86` WoW64; rechaza siempre `x86 → x64`) y coincidencia exacta `target == dll` entre proceso objetivo y cabecera PE.
- **Máquina de estados estricta:** exige `from.ordinal() >= CreatingRemoteThread.ordinal()` para alcanzar `Completed` y descarta eventos de etapa regresivos en `CallbackProgressSink`.
- **Validación estructural PE32/PE32+:** verifica firmas `MZ` y `PE\0\0`, consistencia máquina vs formato PE32/PE32+, bandera `IMAGE_FILE_EXECUTABLE_IMAGE`, bandera `IMAGE_FILE_DLL`, subsistema user-mode (`WindowsGui` o `WindowsCui`), `SizeOfHeaders`, `SizeOfImage`, no-solapamiento de secciones (`raw_ptr >= size_of_headers`) ni `AddressOfEntryPoint` sobre cabeceras, límites de secciones respecto al tamaño en disco, traducción RVA→offset en `u64`, parsing acotado de *Import Table* (`MAX_IMPORT_DESCRIPTORS = 512`) y *Export Table* exigiendo terminador `\0` real, detección de `CLR IL-Only` y cálculo SHA-256 por streaming.
- **Higiene estricta de rutas Windows (`path_rules`):**
  - Rechaza cadenas vacías, rutas que superen `32,767` unidades UTF-16 (`UNICODE_STRING`), caracteres NUL o de control ASCII (`0x00..=0x1F`), directorios y rutas no absolutas tras canonicalización.
  - Rechaza espacios de nombres de dispositivos Win32/NT y prefijos verbatim con barra inclinada (`\\.\`, `//./`, `\??\`, `/??/`, `//?/`, `\\?\PIPE\`, `\\?\GLOBALROOT\`, etc.).
  - Rechaza caracteres ilegales de nombres de archivo Win32 (`< > " | ? *`) y *NTFS Alternate Data Streams* (`foo.dll:stream`).
  - Rechaza nombres reservados de dispositivos DOS/consola (`CON`, `NUL`, `AUX`, `PRN`, `COM1`–`COM9`, `LPT1`–`LPT9`, `CONIN$`, `CONOUT$`).
  - Rechaza segmentos con espacios o puntos finales y segmentos `.` / `..` en rutas canónicas.
- **Timeouts acotados y verificación en Watch/UI:** impone `100ms <= timeout <= 60s` tanto en `Inject` como en `StartWatch`, exige inspección PE válida antes de habilitar `Inject` o `Start Watch` en la UI, y limita `WaitForSingleObject` estrictamente por debajo de `INFINITE` (`u32::MAX - 1`).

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
