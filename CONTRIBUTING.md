# Guía de Contribución — Condor

Gracias por tu interés en contribuir a **Condor**. Este proyecto sigue estándares estrictos de ingeniería de sistemas en Rust y Windows Internals (detallados también en [`AGENTS.md`](AGENTS.md)).

---

## 1. Estándares de Código

1. **Modularidad y tamaño máximo por archivo:**
   - Ningún archivo `.rs` de producción debe superar las **200–250 líneas**. Si un módulo crece, divídelo en submódulos cohesivos.
   - Mantén funciones cortas (umbral de clippy configurado en **45 líneas** en `clippy.toml`).
2. **Disciplina de `unsafe` y manejo de errores:**
   - No introduzcas `unsafe` fuera de `crates/injector-win32` (ni fuera de `DllMain` en `crates/test-payload`).
   - Todo bloque o función `unsafe` requiere un comentario `// SAFETY:` explícito documentando invariantes y ausencia de UB.
   - Prohibido `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, `unimplemented!()` y `dbg!()` tanto en producción como en tests (`clippy.toml` los deniega explícitamente).
   - Usa errores tipados con `thiserror` (`DomainError` / `PeValidationError`); reserva `anyhow` únicamente para el binario final (`injector-gui/src/main.rs`).
3. **Respeto a la Arquitectura Hexagonal:**
   - `injector-domain` no puede depender de Win32 ni de GPUI.
   - `injector-gui` no puede invocar APIs Win32 ni operaciones bloqueantes desde el hilo de renderizado; toda comunicación pasa por `AppCommand` / `AppEvent` sobre `injector-app`.
4. **Precisiones de APIs:**
   - Verifica siempre firmas reales de `windows` (`0.101`) y `gpui-kit` (`0.13`) antes de añadir código; habilita únicamente los features granulares mínimos en `Cargo.toml`.

---

## 2. Estrategia de Testing Obligatoria

Ninguna funcionalidad o corrección se considera completa sin cobertura en sus capas correspondientes:

1. **Unit tests (mockeados):** lógica de dominio, máquina de estados, validaciones PE/rutas y casos límite mediante mocks de los puertos de `injector-domain` (ej. `NoopModuleInspector`).
2. **Integration & E2E tests (Windows reales):** pruebas en `crates/injector-win32/tests/` usando el arnés compartido `common/mod.rs` (`TestTargetGuard`, `test-target.exe` y `test_payload.dll` + `NamedEvent`) tanto en `x64` como en `i686-pc-windows-msvc` (WoW64 `x64 → x86`), garantizando limpieza RAII incluso ante fallos.
3. **UI tests (GPUI headless):** pruebas de estado, renderizado virtualizado e interacciones clave en `crates/injector-gui/tests/` con `#[gpui_kit::test]` y `TestAppContext`.
4. **Tests adversariales / Chaos:** suites `chaos_break_*`, `red_team_*` y `audit_*` verificando invariantes de seguridad, reciclaje de PID y casos límite de PE/rutas.

---

## 3. Definition of Done (Gate de Calidad)

Antes de abrir un Pull Request, asegúrate de tener instalado el target `i686-pc-windows-msvc` (`rustup target add i686-pc-windows-msvc`) y verifica que los tres comandos pasen con código de salida `0` y **cero warnings** (el pipeline [`.github/workflows/ci.yml`](.github/workflows/ci.yml) ejecuta este mismo gate más la verificación de `≤ 250` líneas por archivo de producción y compilación `--release` en `windows-latest`):

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

---

## 4. Flujo de Trabajo Recomendado

1. Crea una rama descriptiva desde `main` (`feat/...`, `fix/...`, `perf/...`, `docs/...`).
2. Mantén commits pequeños, atómicos y con mensajes claros en imperativo.
3. Actualiza la documentación en `README.md` o `docs/` cuando cambies arquitectura, puertos, comandos o atajos de teclado.
