# Arquitectura Técnica de Condor

Condor está diseñado siguiendo **Arquitectura Hexagonal (Ports & Adapters)** sobre un Cargo Workspace de seis crates. El objetivo es que toda la lógica de validación, máquina de estados y orquestación sea determinista y 100% testeable sin tocar el sistema operativo, aislando Win32 y el código `unsafe` en un único adaptador.

---

## 1. Mapa de Crates y Fronteras

| Crate | Rol | `unsafe` permitido | Dependencias clave |
| :--- | :--- | :--- | :--- |
| `injector-domain` | Modelos puros, errores tipados, reglas PE/rutas, máquina de estados y traits (puertos) | **Prohibido** (`#![forbid(unsafe_code)]`) | `thiserror` |
| `injector-win32` | Adaptadores Win32/NT, RAII, parser PE32/PE32+ (imports/exports/CLR/SHA-256), WoW64 `x64 → x86`, `LoadLibraryW` y `FreeLibrary` | **Sí** (con `// SAFETY:` obligatorio) | `injector-domain`, `windows` (features granulares), `sha2`, `tracing` |
| `injector-app` | Servicio de casos de uso, pipeline con preflight, **Watch & Auto-Inject**, historial y worker dedicado | **Prohibido** (`#![forbid(unsafe_code)]`) | `injector-domain`, `async-channel`, `tracing` |
| `injector-gui` | Interfaz de escritorio en GPUI (`gpui-kit`), estado reactivo y composition root | **Prohibido** (`#![forbid(unsafe_code)]`) | `gpui-kit`, `injector-app`, `injector-domain`, `injector-win32` (solo en `main.rs`), `anyhow` |
| `test-target` | Proceso objetivo inofensivo con watchdog de 30s para pruebas E2E | **Prohibido** (`#![forbid(unsafe_code)]`) | `std` |
| `test-payload` | Biblioteca `cdylib` de prueba que señaliza un `NamedEvent` dentro de `DllMain` | **Sí** (solo `DllMain` FFI) | `windows` (mínimo) |

### Puertos definidos en `injector-domain`

- `ProcessEnumerator`: captura snapshots del SO (`list_processes`, incluyendo `IntegrityLevel` e inyectabilidad efectiva), consulta directa por PID (`find_by_pid`) y consulta de solo lectura de privilegios (`current_privilege_level`).
- `ProcessOpener` / `ProcessHandle` / `RemoteMemory`: apertura con máscara mínima (`ProcessAccess`), inspección de arquitectura/liveness/`creation_time`, asignación remota RAII, escritura y ejecución de hilos remotos con timeout acotado.
- `PeInspector`: lectura y validación estructural de cabeceras PE32 y PE32+, tabla de *Imports*, banderas CLR (`IL-Only`) y hash SHA-256.
- `ModuleInspector`: verificación post-inyección de dirección base cargada y enumeración completa de módulos remotos (`list_modules`) con base, tamaño y ruta (`Win32ModuleInspector` en producción, `NoopModuleInspector` en tests unitarios aislados).
- `ModuleEjector`: descarga segura de módulos cargados vía `FreeLibrary` (`Win32ModuleEjector` / `NoopModuleEjector`), respetando la guardia de módulos críticos del sistema (`is_system_critical_module`) y verificación post-descarga.
- `InjectionStrategy` + `ProgressSink`: abstracción extensible para técnicas de inyección (`LoadLibraryWStrategy`, preparada para APC, `NtCreateThreadEx` o Manual Mapping).

---

## 2. Ciclo de Vida de una Inyección

```mermaid
sequenceDiagram
    participant UI as GPUI (AppState)
    participant W as condor-worker
    participant S as InjectionService
    participant D as injector-domain
    participant OS as injector-win32

    UI->>W: AppCommand::Inject(InjectionRequest)
    W->>S: handle_command()
    S->>D: validate_preliminary_request (PID != 0, no self, timeout, path hygiene)
    S->>OS: enumerator.find_by_pid(pid) [O(1)]
    S->>OS: path_resolver.resolve() + pe_inspector.inspect() [4 KiB incremental]
    S->>D: validate_injection_request() -> ValidatedInjectionRequest
    S->>OS: strategy.inject(opener, validated, progress_sink)
    OS->>OS: OpenProcess(minimal) + verify_live_target(arch, alive, creation_time)
    OS->>OS: VirtualAllocEx (RAII) + WriteProcessMemory (UTF-16 NUL)
    OS->>OS: CreateRemoteThread(LoadLibraryW) + WaitForSingleObject(timeout)
    alt Completado a tiempo
        OS->>OS: Drop RemoteAllocation (VirtualFreeEx)
        OS->>OS: ModuleInspector (PSAPI -> fallback ToolHelp si no disponible)
        OS-->>S: Ok(InjectionOutcome)
    else Timeout o error de espera
        OS->>OS: remote_mem.disarm() (evita remote UAF)
        OS-->>S: Err(RemoteThreadTimedOut / OsError)
    end
    S-->>UI: AppEvent::InjectionSucceeded / OperationFailed + Log
```

### Máquina de Estados (`OperationState`)

Las transiciones están protegidas por `OperationState::transition_to`:
- `Idle` → `Inspecting` → `Idle` / `Failed`.
- `Idle` / `Succeeded` / `Failed` → `Injecting { pid, stage: Validating }` → etapas estrictamente crecientes según `InjectionStage::ordinal()` → `Succeeded { pid }` o `Failed`.
- `can_advance_stage` exige `from.ordinal() >= CreatingRemoteThread.ordinal()` para transicionar a `Completed` (impidiendo saltar la ejecución remota desde etapas previas).
- `run_injection_pipeline` ejecuta un *preflight* sobre accesibilidad, inyectabilidad y arquitectura del proceso objetivo antes de resolver o hashear la DLL en disco (`validate_dll_path` precede a `pe_inspector.inspect`).
- `CallbackProgressSink` descarta etapas ilegales o regresivas sin reenviarlas a la UI y retiene `InjectionStage::Completed` hasta confirmar que `strategy.inject()` devuelve `Ok(outcome)`.

---

## 3. Decisiones Clave de Windows Internals

### 3.1. RAII y Prevención de *Remote Use-After-Free*
- **`SafeHandle`:** garantiza que todo `HANDLE` es distinto de `NULL` e `INVALID_HANDLE_VALUE` y llama a `CloseHandle` una sola vez en `Drop`.
- **`RemoteAllocation`:** retiene un `Arc<SafeHandle>` hacia el proceso destino, de modo que `VirtualFreeEx(..., MEM_RELEASE)` nunca falla por cierre prematuro del handle de proceso sin importar el orden de `Drop`.
- **Protección contra timeout (`disarm()`):** si `WaitForSingleObject` expira o falla tras haberse creado el hilo remoto, el hilo podría seguir leyendo la ruta UTF-16 en memoria remota. Condor invoca `remote_mem.disarm()`, sacrificando intencionalmente una página remota pequeña antes que provocar un *Use-After-Free* o crash en el proceso objetivo.

### 3.2. Protección contra Reciclaje de PID (TOCTOU)
Windows recicla PIDs rápidamente cuando un proceso termina. Condor captura `GetProcessTimes` (`creation_time` en ticks `FILETIME` de 100 ns) durante `find_by_pid` / `list_processes`, lo propaga en `ValidatedInjectionRequest` y vuelve a consultarlo sobre el `Win32ProcessHandle` recién abierto antes de asignar memoria remota. Si los timestamps difieren, la inyección se aborta con `DomainError::ProcessExited`.

### 3.3. Enumeración, Integridad, WoW64 (`x64 → x86`), Módulos y Eyección (`FreeLibrary`)
- **`find_by_pid` en $O(1)$ con paridad de `parent_pid`:** abre directamente el PID con `PROCESS_QUERY_LIMITED_INFORMATION`, consulta `parent_pid` vía `NtQueryInformationProcess(ProcessBasicInformation)` y recurre a `CreateToolhelp32Snapshot` únicamente ante PID 0, acceso denegado o nombre de imagen vacío.
- **Integridad e inyectabilidad efectiva:** `query_process_integrity` consulta `TokenIntegrityLevel` + `GetSidSubAuthority` para clasificar `Untrusted`, `Low`, `Medium`, `High`, `System` o `Protected`. `probe_injectable_for_arch` ejecuta una sonda `OpenProcess(VM_OPERATION | VM_WRITE | CREATE_THREAD)` cerrada inmediatamente vía `SafeHandle` y, para objetivos `x86` WoW64 bajo host `x64`, verifica además `is_wow64_loader_ready` (que `kernel32.dll` de 32 bits ya esté mapeada) para no anunciar procesos `CREATE_SUSPENDED` sin inicializar como inyectables.
- **Soporte Cross-Architecture WoW64 (`x64 → x86`):** `strategy/wow64.rs` enumera los módulos de 32 bits mediante `EnumProcessModulesEx(..., LIST_MODULES_32BIT)`, traduce `%SystemRoot%\System32\...` reportado por el PEB WoW64 hacia `%SystemRoot%\SysWOW64\...` al abrir en disco desde el host `x64`, valida `Architecture::X86` en la cabecera COFF y resuelve `LoadLibraryW` / `FreeLibrary` mediante `pe/exports.rs` + `pe/export_table.rs` (búsqueda binaria, *forwarders* multi-punto y por ordinal `#N`), exigiendo que tanto la rutina como el buffer remoto estén en el espacio de direcciones de 32 bits (`<= u32::MAX`).
- **Reutilización de buffers UTF-16 y comparación NTFS:** `list_processes` y `module_check` reutilizan un `Vec<u16>` scratch; `list_loaded_modules` filtra automáticamente con `LIST_MODULES_32BIT` en objetivos WoW64 para omitir thunks `wow64*.dll` de 64 bits; y las rutas se comparan mediante `CompareStringOrdinal(..., true)` (semántica ordinal NTFS).
- **Descarga remota endurecida (`Win32ModuleEjector`):** normaliza nombres/rutas en `is_system_critical_module` (bloqueando `.exe`, core OS DLLs y `wow64*.dll`), verifica previamente en vivo contra `ModuleInspector::list_modules(pid)` que `base_address` corresponde a un módulo realmente mapeado y no crítico (impidiendo spoofing de nombre o direcciones arbitrarias), abre el proceso solo con `PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_CREATE_THREAD`, verifica `creation_time` y arquitectura, ejecuta `FreeLibrary` (nativo o WoW64) y usa verificación post-descarga tri-estado (`EjectVerification`: nunca reporta `unloaded: true` si la consulta falla o viene vacía).

### 3.4. Separación CQS de Privilegios y Elevación UAC
`query_current_privilege_level()` abre el token solo con `TOKEN_QUERY` y lee `TokenElevation` + `TokenPrivileges` sin mutar estado. La activación de `SeDebugPrivilege` (`AdjustTokenPrivileges`) ocurre únicamente mediante llamada explícita a `try_enable_se_debug_privilege()` en `main.rs`. Cuando el usuario lo solicita desde la interfaz, `relaunch_elevated()` invoca `ShellExecuteW` con el verbo `"runas"` sobre el ejecutable actual sin forzar elevación por manifiesto.

### 3.5. Parser PE32/PE32+ Incremental, Imports, Exports, CLR y SHA-256
`Win32PeInspector` realiza una lectura inicial acotada de 4 KiB desde `e_lfanew`, calcula el tamaño exacto de cabeceras y lee bytes adicionales (techo de 1 MiB) únicamente si la tabla de secciones excede los 4 KiB. Todo el parsing es 100% Rust seguro (`0 unsafe`) e incluye:
- Validación de no-solapamiento de secciones (`raw_ptr >= size_of_headers`) y `AddressOfEntryPoint` fuera de las cabeceras PE (`entry_point_rva == 0 || entry_point_rva >= size_of_headers`).
- Traducción `rva_to_file_offset` en aritmética `u64` (sin desbordes que aborten secciones válidas posteriores).
- Parsing acotado de `IMAGE_IMPORT_DESCRIPTOR` (`MAX_IMPORT_DESCRIPTORS = 512`) exigiendo terminador `\0` real en cadenas ASCII, clasificando *API Sets* (`api-ms-win-*`/`ext-ms-win-*`) y resolviendo dependencias contra `System32`/`SysWOW64`.
- Parsing acotado de `IMAGE_EXPORT_DIRECTORY` (`pe/exports.rs` + `pe/export_table.rs`) con búsqueda binaria, *forwarders* multi-punto y *forwarders* por ordinal (`#N`).
- Detección de ensamblados `.NET` puros (`COMIMAGE_FLAGS_ILONLY = 0x1`) y hash **SHA-256** por streaming en bloques de 16 KiB (`sha2`).

### 3.6. Disciplina de Loader Lock en `test-payload`
`crates/test-payload` evita deliberadamente cualquier asignación en heap, locks de Rust, `std::fmt` o carga de módulos dentro de `DllMain(DLL_PROCESS_ATTACH)`: formatea el nombre del evento `Local\CondorTestPayload_<pid>` en un buffer fijo en stack (`[u16; 64]`) y solo invoca `DisableThreadLibraryCalls`, `GetCurrentProcessId`, `OpenEventW`, `SetEvent` y `CloseHandle`.

---

## 4. Concurrencia y Rendimiento en GPUI

- **Aislamiento del hilo de renderizado:** toda llamada al sistema operativo corre en el hilo dedicado `"condor-worker"`. Al cerrar la ventana, `AppWorkerHandle::drop` cierra los canales y señaliza parada sin bloquear `join()` en el hilo de UI.
- **Watch & Auto-Inject sin inanición (`watch.rs` + `worker.rs`):** cuando Watch está inactivo, `condor-worker` bloquea con 0% CPU en `cmd_rx.recv_blocking()`. Al activarse, mantiene un reloj persistente `next_watch_tick` (intervalo de 250 ms) que impide la inanición bajo ráfagas continuas de comandos UI, y fija `(ProcessId, creation_time)` tanto en `PendingMatch` (durante `settle_delay`) como en `triggered` para neutralizar el reciclaje de PID.
- **Correlación monotónica (`inspect_generation` / `modules_generation` / `request_id`):** cada cambio de ruta DLL o de proceso objetivo incrementa su contador monotónico (`u64`). Las respuestas tardías con `request_id` obsoleto se descartan; los fallos de `list_modules` se propagan explícitamente vía `ModulesLoadState::Error(String)`.
- **Protección de selección y readiness estricto en GPUI:** `TargetSelection` almacena `(pid, creation_time)` y nunca resucita una selección `Exited` si el SO reutiliza el mismo PID. `inject_readiness()` exige un `PeMetadata` inspeccionado y compatible con la arquitectura del objetivo seleccionado (`ReadinessReason::PeNotInspected` / `InspectionFailed` en caso contrario).
- **Coalescing, virtualización y zero-alloc:** tanto `AppState` (`refresh_in_flight`) como `condor-worker` agrupan refrescos duplicados; los procesos se ordenan con comparación ASCII sin alocaciones; el filtrado se cachea en `filtered_indices: Vec<usize>`; y las vistas de procesos, consola, módulos e historial usan `gpui_kit::uniform_list`.
