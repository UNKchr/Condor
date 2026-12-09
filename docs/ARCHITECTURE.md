# Arquitectura Técnica de Condor

Condor está diseñado siguiendo **Arquitectura Hexagonal (Ports & Adapters)** sobre un Cargo Workspace de seis crates. El objetivo es que toda la lógica de validación, máquina de estados y orquestación sea determinista y 100% testeable sin tocar el sistema operativo, aislando Win32 y el código `unsafe` en un único adaptador.

---

## 1. Mapa de Crates y Fronteras

| Crate | Rol | `unsafe` permitido | Dependencias clave |
| :--- | :--- | :--- | :--- |
| `injector-domain` | Modelos puros, errores tipados, reglas PE/rutas, máquina de estados y traits (puertos) | **Prohibido** (`#![forbid(unsafe_code)]`) | `thiserror` |
| `injector-win32` | Adaptadores Win32/NT, RAII, parser PE32/PE32+ (imports/CLR/SHA-256), `LoadLibraryW` y `FreeLibrary` | **Sí** (con `// SAFETY:` obligatorio) | `injector-domain`, `windows` (features granulares), `sha2`, `tracing` |
| `injector-app` | Servicio de casos de uso, pipeline de validación/ejecución, historial y worker dedicado | **Prohibido** (`#![forbid(unsafe_code)]`) | `injector-domain`, `async-channel`, `tracing` |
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
- `CallbackProgressSink` retiene `InjectionStage::Completed` hasta confirmar que `strategy.inject()` devuelve `Ok(outcome)` y rechaza llegar a `Succeeded` si se emitió `InjectionStage::Failed`.

---

## 3. Decisiones Clave de Windows Internals

### 3.1. RAII y Prevención de *Remote Use-After-Free*
- **`SafeHandle`:** garantiza que todo `HANDLE` es distinto de `NULL` e `INVALID_HANDLE_VALUE` y llama a `CloseHandle` una sola vez en `Drop`.
- **`RemoteAllocation`:** retiene un `Arc<SafeHandle>` hacia el proceso destino, de modo que `VirtualFreeEx(..., MEM_RELEASE)` nunca falla por cierre prematuro del handle de proceso sin importar el orden de `Drop`.
- **Protección contra timeout (`disarm()`):** si `WaitForSingleObject` expira o falla tras haberse creado el hilo remoto, el hilo podría seguir leyendo la ruta UTF-16 en memoria remota. Condor invoca `remote_mem.disarm()`, sacrificando intencionalmente una página remota pequeña antes que provocar un *Use-After-Free* o crash en el proceso objetivo.

### 3.2. Protección contra Reciclaje de PID (TOCTOU)
Windows recicla PIDs rápidamente cuando un proceso termina. Condor captura `GetProcessTimes` (`creation_time` en ticks `FILETIME` de 100 ns) durante `find_by_pid` / `list_processes`, lo propaga en `ValidatedInjectionRequest` y vuelve a consultarlo sobre el `Win32ProcessHandle` recién abierto antes de asignar memoria remota. Si los timestamps difieren, la inyección se aborta con `DomainError::ProcessExited`.

### 3.3. Enumeración, Integridad, Módulos y Eyección (`FreeLibrary`)
- **`find_by_pid` en $O(1)$:** abre directamente el PID con `PROCESS_QUERY_LIMITED_INFORMATION` (~4 syscalls frente a ~1000 del snapshot completo), recurriendo a `CreateToolhelp32Snapshot` únicamente ante PID 0 o acceso denegado.
- **Integridad e inyectabilidad efectiva:** `query_process_integrity` consulta `TokenIntegrityLevel` + `GetSidSubAuthority` para clasificar `Untrusted`, `Low`, `Medium`, `High`, `System` o `Protected`. `probe_injectable` ejecuta una sonda `OpenProcess(VM_OPERATION | VM_WRITE | CREATE_THREAD)` cerrada inmediatamente vía `SafeHandle` para reflejar la inyectabilidad real sin esperar a un fallo tardío.
- **Reutilización de buffers UTF-16:** tanto `list_processes` (`QueryFullProcessImageNameW`) como `module_check` (`GetModuleFileNameExW`) reutilizan un único `Vec<u16>` scratch durante todo el recorrido.
- **Rutas largas y comparación NTFS:** se preservan prefijos `\\?\` cuando la ruta alcanza `MAX_PATH` (260 UTF-16), se prioriza `EnumProcessModulesEx` + `GetModuleFileNameExW` (soporta hasta 32K caracteres sin truncamiento) y se comparan rutas mediante `CompareStringOrdinal(..., true)` para replicar la semántica case-insensitive ordinal de NTFS. `ToolHelp` solo se invoca si PSAPI no estuvo disponible (nunca cuando PSAPI confirmó limpiamente que el módulo no está cargado).
- **Enumeración y descarga remota (`Win32ModuleEjector`):** `list_loaded_modules` usa `EnumProcessModulesEx` + `GetModuleInformation` (`MODULEINFO`) + `GetModuleFileNameExW`. Al descargar un módulo, Condor bloquea ejecutables `.exe` y DLLs críticas del sistema (`is_system_critical_module`), abre el proceso solo con `PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_CREATE_THREAD`, verifica `creation_time`, ejecuta `CreateRemoteThread(FreeLibrary, base_address)` y comprueba después si el módulo fue descargado realmente (`unloaded: true`) o si permanece residente por `refcount > 1`.

### 3.4. Separación CQS de Privilegios y Elevación UAC
`query_current_privilege_level()` abre el token solo con `TOKEN_QUERY` y lee `TokenElevation` + `TokenPrivileges` sin mutar estado. La activación de `SeDebugPrivilege` (`AdjustTokenPrivileges`) ocurre únicamente mediante llamada explícita a `try_enable_se_debug_privilege()` en `main.rs`. Cuando el usuario lo solicita desde la interfaz, `relaunch_elevated()` invoca `ShellExecuteW` con el verbo `"runas"` sobre el ejecutable actual sin forzar elevación por manifiesto.

### 3.5. Parser PE32/PE32+ Incremental, Imports, CLR y SHA-256
`Win32PeInspector` realiza una lectura inicial acotada de 4 KiB desde `e_lfanew`, calcula el tamaño exacto de cabeceras (`24 + SizeOfOptionalHeader + NumberOfSections * 40`) y lee bytes adicionales (hasta un techo de 1 MiB) únicamente si la tabla de secciones excede los 4 KiB. Sobre el archivo abierto, el parser 100% seguro (cero `unsafe`) también:
- Mapea RVAs a offsets de archivo para recorrer `IMAGE_IMPORT_DESCRIPTOR` (acotado a `MAX_IMPORT_DESCRIPTORS = 512`), clasificando *API Sets* (`api-ms-win-*`/`ext-ms-win-*`) y comprobando la disponibilidad de cada DLL importada en el directorio objetivo y rutas del loader de Windows.
- Inspecciona `IMAGE_COR20_HEADER::Flags` para detectar ensamblados `.NET` puramente gestionados (`COMIMAGE_FLAGS_ILONLY = 0x1`).
- Calcula el hash **SHA-256** por streaming en bloques de 16 KiB (`sha2`).

### 3.6. Disciplina de Loader Lock en `test-payload`
`crates/test-payload` evita deliberadamente cualquier asignación en heap, locks de Rust, `std::fmt` o carga de módulos dentro de `DllMain(DLL_PROCESS_ATTACH)`: formatea el nombre del evento `Local\CondorTestPayload_<pid>` en un buffer fijo en stack (`[u16; 64]`) y solo invoca `DisableThreadLibraryCalls`, `GetCurrentProcessId`, `OpenEventW`, `SetEvent` y `CloseHandle`.

---

## 4. Concurrencia y Rendimiento en GPUI

- **Aislamiento del hilo de renderizado:** toda llamada al sistema operativo corre en el hilo dedicado `"condor-worker"`. Al cerrar la ventana, `AppWorkerHandle::drop` cierra los canales y señaliza parada sin bloquear `join()` en el hilo de UI.
- **Correlación monotónica (`inspect_generation` / `modules_generation` / `request_id`):** cada cambio de ruta DLL o de proceso objetivo incrementa su contador monotónico (`u64`). Las respuestas tardías (`DllInspected`, `ModulesLoaded` o errores asociados) con un `request_id` obsoleto se descartan sin sobrescribir el estado actual.
- **Coalescing de refrescos:** tanto `AppState` (`refresh_in_flight`) como `condor-worker` (drenado de `RefreshProcesses` consecutivos preservando comandos posteriores en un slot `deferred`) evitan ráfagas de snapshots redundantes.
- **Virtualización y zero-alloc:** los procesos se ordenan con comparación ASCII case-insensitive sin alocaciones, el filtrado se cachea en `filtered_indices: Vec<usize>`, y las vistas de procesos, consola de eventos, módulos cargados e historial usan `gpui_kit::uniform_list` con `UniformListScrollHandle` para renderizar únicamente las filas visibles.
