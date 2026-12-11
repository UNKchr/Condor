<div align="center">
  <img src="crates/injector-gui/assets/condor-logo.png" alt="Condor Logo" width="96" height="96" />
  <h1>Condor</h1>
  <p><strong>Inyector nativo de DLLs para Windows escrito en Rust con arquitectura hexagonal y GUI acelerada en GPUI.</strong></p>
  <p>
    <img alt="Rust 1.85+ (Edition 2024)" src="https://img.shields.io/badge/Rust-1.85%2B%20(2024)-orange?logo=rust" />
    <img alt="Platform Windows" src="https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6?logo=windows" />
    <img alt="GUI GPUI" src="https://img.shields.io/badge/GUI-GPUI%20(gpui--kit)-DF4F2B" />
    <img alt="License MIT OR Apache-2.0" src="https://img.shields.io/badge/License-MIT%20OR%20Apache--2.0-blue" />
  </p>
</div>

---

> **Aviso de uso responsable:** Condor es una herramienta de ingeniería de sistemas orientada a depuración, pruebas de software, instrumentación, ingeniería inversa autorizada e investigación de Windows Internals. Utilízala únicamente sobre procesos y sistemas de tu propiedad o donde cuentes con autorización explícita.

---

## Características principales

- **Arquitectura Hexagonal (Ports & Adapters):** separación estricta entre dominio puro (`injector-domain`), adaptadores Win32 (`injector-win32`), orquestación asíncrona (`injector-app`) e interfaz gráfica (`injector-gui`).
- **Aislamiento estricto de `unsafe`:** `#![forbid(unsafe_code)]` en todos los crates salvo `injector-win32` y el punto de entrada `DllMain` de `test-payload`. Cada bloque `unsafe` documenta sus invariantes con `// SAFETY:`. Prohibidos `.unwrap()`, `.expect()`, `panic!()` y `todo!()` a nivel de workspace.
- **Precisión en Windows Internals:**
  - **Soporte Cross-Architecture WoW64 (`x64 → x86`):** inyección `LoadLibraryW`, listado de módulos de 32 bits (`LIST_MODULES_32BIT`) y descarga remota `FreeLibrary` desde Condor `x64` hacia procesos `x86` WoW64. Resuelve símbolos de `SysWOW64\kernel32.dll` en Rust puro seguro parseando `IMAGE_EXPORT_DIRECTORY` (con traducción del *WoW64 File System Redirector* `System32` → `SysWOW64`, soporte para *forwarders* multi-punto y por ordinal `#N`, validación de `Architecture::X86` en disco y cota de direcciones `<= u32::MAX`), bloqueando siempre `x86 → x64` y cualquier mezcla `x64`/`x86` entre objetivo y DLL.
  - Permisos mínimos explícitos (`PROCESS_QUERY_LIMITED_INFORMATION`, `PROCESS_VM_OPERATION`, `PROCESS_VM_WRITE`, `PROCESS_CREATE_THREAD` para inyección; únicamente `PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_CREATE_THREAD` para descarga vía `FreeLibrary`).
  - Integridad de procesos (*Mandatory Integrity Control*: `Untrusted` → `Protected`) mediante `TokenIntegrityLevel` y sonda no intrusiva de inyectabilidad real (`probe_injectable_for_arch`), que además verifica la inicialización del loader de 32 bits en procesos WoW64 para no anunciar procesos `CREATE_SUSPENDED` como inyectables.
  - Elevación opcional bajo demanda mediante UAC (`ShellExecuteW` con verbo `"runas"`) manteniendo el manifiesto en `asInvoker`.
  - Wrappers RAII (`SafeHandle`, `RemoteAllocation` con `Arc<SafeHandle>` y mecanismo `disarm()` ante timeout para evitar *Remote Use-After-Free*).
  - Protección anti-reciclaje de PID (*PID reuse TOCTOU*) verificando `GetProcessTimes` (`creation_time`) en inyección, eyección, **Watch & Auto-Inject** y selección de objetivo en la GUI (`TargetSelection`).
  - Búsqueda directa de proceso por PID en $O(1)$ (`find_by_pid`, incluyendo `parent_pid` vía `NtQueryInformationProcess(ProcessBasicInformation)`) y enumeración con reutilización de buffers UTF-16.
  - Inspección PE32 / PE32+ en Rust puro seguro con lectura incremental (4 KiB iniciales), validando `IMAGE_FILE_DLL`, subsistema user-mode (`WindowsGui`/`WindowsCui`), solapamiento de secciones/entrypoint sobre cabeceras, traducción RVA→offset en `u64`, tabla de *Imports* (`IMAGE_IMPORT_DESCRIPTOR`, clasificación de *API Sets*, rechazo de nombres sin terminador `\0` y detección de dependencias faltantes), *Export Directory*, detección `CLR IL-Only` (`IMAGE_COR20_HEADER::Flags`), huella SHA-256 por streaming y compatibilidad estricta de arquitectura (`x86` / `x64` / `ARM64`).
  - Higiene de rutas Windows (UTF-16 `PCWSTR`, límite estricto de `32,767` unidades UTF-16, rechazo de NTFS Alternate Data Streams, prefijos Win32/NT `\\.\`, `\??\`, `//?/`, caracteres ilegales `< > " | ? *` y de control `0x00..=0x1F`, nombres DOS reservados y traversal `.`/`..`).
  - Enumeración de módulos cargados (`EnumProcessModulesEx` + `GetModuleInformation` + `GetModuleFileNameExW`), verificación post-inyección de dirección base real de 64 bits con comparación NTFS (`CompareStringOrdinal`) y descarga remota (*Eject*) vía `FreeLibrary` con validación previa en vivo de `base_address`, guardia normalizada de módulos críticos del sistema (`is_system_critical_module`, incluyendo `wow64*.dll`) y verificación post-descarga tri-estado.
  - Separación CQS de privilegios (`query_current_privilege_level` en modo solo lectura sobre `TokenPrivileges` vs activación explícita de `SeDebugPrivilege`).
- **Interfaz de escritorio nativa en GPUI (`gpui-kit`):**
  - Hilo dedicado `"condor-worker"` sobre `async-channel` (cero bloqueos en el hilo de renderizado), correlación monotónica (`request_id` y `modules_generation`), coalescing de refrescos duplicados y modo **Watch & Auto-Inject** no bloqueante con reloj persistente anti-inanición y *settle delay* configurable (`0ms / 500ms / 1500ms`).
  - Listas virtualizadas con `uniform_list` y filtrado en caché zero-alloc para procesos (`Compatible` incluye `x64` + `x86` en hosts `x64`), consola de eventos, módulos cargados e historial de operaciones.
  - Panel de detalles del objetivo (PID, integridad, inyectabilidad, estado vivo/terminado sin resurrección por reciclaje de PID), tarjeta de resultado con base de 64 bits copiable, tarjeta PE con badge `x86 (WoW64)`, SHA-256 copiable y advertencias de imports/CLR, limpieza visual del prefijo `\\?\` en rutas cortas, presets de timeout (`1s / 5s / 15s / 30s / 60s`), *Drag & Drop* de archivos `.dll`, botón `Inject` con *tooltip* explicativo (exigiendo inspección PE exitosa), filtros/copia de logs y pestañas inferiores (`Event Console`, `Loaded Modules` con errores explícitos, `History`, `Watch`).
  - Temas **Obsidian Dark** (predeterminado) y **Crisp Light** intercambiables en vivo.
- **Suite de pruebas en 3 capas (`139 tests`) + CI en GitHub Actions:** unit tests mockeados, pruebas de integración y E2E reales en Windows (`x64` e `i686` WoW64 con `test-target` + `test-payload` y Named Events respetando el *Windows Loader Lock*), suites adversariales/red-team/`chaos_break_*`/`audit_*` y UI tests headless en `#[gpui_kit::test]`.

---

## Estructura del Workspace

```text
Condor/
├── .github/workflows/
│   └── ci.yml             # Pipeline CI en windows-latest (fmt, clippy, límite 250 líneas, tests x64+i686 y release)
├── crates/
│   ├── injector-domain/   # Modelos puros, puertos (traits), validaciones PE/rutas y máquina de estados (0 unsafe)
│   ├── injector-win32/    # Adaptadores Win32/NT (windows crate), RAII, parser PE/Exports, WoW64 y LoadLibraryW/FreeLibrary
│   ├── injector-app/      # Orquestador de casos de uso, Watch & Auto-Inject, worker dedicado e historial (0 unsafe)
│   ├── injector-gui/      # App de escritorio GPUI (gpui-kit), vistas reactivas, temas y recursos Win32 (0 unsafe)
│   ├── test-target/       # Binario objetivo inofensivo con watchdog para pruebas E2E (x64 e i686)
│   └── test-payload/      # DLL cdylib mínima compatible con Loader Lock que señaliza un Named Event
├── docs/
│   ├── ARCHITECTURE.md    # Diseño hexagonal, Windows Internals y modelo de concurrencia
│   └── SECURITY.md        # Modelo de amenazas, invariantes de seguridad y uso responsable
├── AGENTS.md              # Estándares de ingeniería del proyecto
├── CONTRIBUTING.md        # Guía de contribución y gate de calidad (DoD)
└── Cargo.toml             # Definición del workspace y lints estrictos
```

```mermaid
flowchart LR
    GUI["injector-gui (GPUI / gpui-kit)"] -->|"AppCommand (async-channel)"| APP["injector-app (condor-worker)"]
    APP -->|"AppEvent (async-channel)"| GUI
    APP -->|"Traits / Puertos"| DOM["injector-domain (Puro, 0 unsafe)"]
    WIN["injector-win32 (Win32 / RAII)"] -.->|"Implementa puertos"| DOM
    GUI -.->|"Composition Root (main.rs)"| WIN
```

---

## Requisitos

- **Sistema operativo:** Windows 10 / Windows 11 (`x64`, `x86` o `ARM64`; desde `x64` soporta objetivos `x64` nativos y `x86` WoW64).
- **Toolchain Rust:** `rustc >= 1.85` (Edition 2024) con target `x86_64-pc-windows-msvc` (añade `rustup target add i686-pc-windows-msvc` para ejecutar los tests E2E WoW64 `x64 → x86`).
- **Compilador de recursos (opcional pero recomendado):** `rc.exe` (Windows 10/11 SDK) o `llvm-rc.exe` para incrustar el icono y `VS_VERSION_INFO` en `condor-dll-injector.exe`.

---

## Compilación y ejecución

```powershell
# Ejecutar en modo desarrollo (con trazas en consola)
cargo run --bin condor-dll-injector

# Habilitar trazas detalladas de depuración
$env:RUST_LOG = "condor=debug,injector_app=debug,injector_win32=debug"
cargo run --bin condor-dll-injector

# Compilar binario de producción (LTO thin, sin ventana de consola)
cargo build --release --bin condor-dll-injector
```

El ejecutable de producción se genera en `target/release/condor-dll-injector.exe`.

> **Nota sobre privilegios:** Para inyectar en procesos elevados (High Integrity) o en otras sesiones, ejecuta Condor como Administrador (`SeDebugPrivilege` se solicita de forma explícita al arrancar). Los procesos protegidos del kernel (PPL / Protected Process Light) rechazarán el acceso por diseño del sistema operativo.

---

## Atajos de teclado

| Atajo | Acción |
| :--- | :--- |
| `F5` / `Ctrl+R` | Refrescar lista de procesos |
| `Up` / `Down` | Navegar por los procesos filtrados |
| `Ctrl+F` | Enfocar filtro de procesos (nombre o PID) |
| `Ctrl+O` | Abrir selector nativo de archivo DLL (también soporta *Drag & Drop* de `.dll`) |
| `Ctrl+Enter` | Ejecutar inyección DLL sobre el proceso seleccionado |
| `Ctrl+L` | Limpiar la consola de eventos |
| `Ctrl+Shift+T` | Alternar tema Dark / Light |

---

## Pruebas y Gate de Calidad

Todo cambio debe superar los tres comandos del *Definition of Done*:

```powershell
# 1. Formato estricto
cargo fmt --all -- --check

# 2. Lints pedagógicos y de seguridad (-D warnings, unwrap/expect/panic denegados)
cargo clippy --workspace --all-targets -- -D warnings

# 3. Suite completa (unit, adversarial, red-team, E2E Win32 reales y GPUI headless)
cargo test --workspace
```

---

## Documentación adicional

- [Arquitectura Técnica (`docs/ARCHITECTURE.md`)](docs/ARCHITECTURE.md)
- [Seguridad y Modelo de Amenazas (`docs/SECURITY.md`)](docs/SECURITY.md)
- [Guía de Contribución (`CONTRIBUTING.md`)](CONTRIBUTING.md)

---

## Roadmap

- **Fase A (Completada):** Estabilización de build/formato, correlación `request_id`, `find_by_pid` $O(1)$, protección anti-PID-reuse (`GetProcessTimes`), CQS en privilegios, puerto `ModuleInspector`, lectura PE incremental y virtualización GPUI (`uniform_list`).
- **Fase B (Completada):** Niveles de integridad y sonda real de inyectabilidad, elevación UAC bajo demanda, análisis de *Import Table* + `CLR IL-Only` + SHA-256 por streaming, visor de módulos cargados con descarga (*Eject* vía `FreeLibrary`), *Drag & Drop* de `.dll`, presets de timeout, filtros/timestamps/copia en consola, tarjeta de detalles/resultado y pestaña de historial.
- **Fase C (Completada):** Soporte cross-architecture **WoW64 (`x64 → x86`)** completo para inyección, listado de módulos (`LIST_MODULES_32BIT`) y *Eject* (`SysWOW64\kernel32.dll` + parser PE32 *Export Directory* con forwarders multi-punto/ordinales), modo **Watch & Auto-Inject** con reloj anti-inanición, limpieza visual del prefijo `\\?\`, 20 endurecimientos de auditoría de seguridad/robustez, suite E2E real `i686` (`139` tests) y CI en GitHub Actions.
- **Fase D (Planificada):** *Dev-Loop* rápido (`Reload DLL` en 1 clic, modo *Shadow Copy* opcional, perfiles persistentes y *Recent DLLs*), filtro/vista *User Modules Only* y detalles expandibles de Imports/Exports, SHA-256 pinning + política UNC/SMB y binario CLI headless (`condor-cli`).

---

## Licencia

Distribuido bajo licencia dual a elección del usuario:

- [MIT License](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)
