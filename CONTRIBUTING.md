# Contribuir

Gracias por querer mejorar Zainder Recovery Pro. El proyecto es una herramienta
forense de solo lectura: **la seguridad del origen está por encima de cualquier
funcionalidad**.

## Puesta en marcha

Requisitos: Windows 10/11 x64, Node.js 22+, Rust estable ≥ 1.80 y WebView2.

```powershell
npm ci
npm run lint
npm test
npm run test:rust
npm run check:rust
npm run build
npx tauri build
```

La suite Rust incluye dos pruebas ignoradas a propósito: una necesita hardware
real con permisos de administrador y otra ~4,3 GiB libres. No las actives en CI.

## Reglas del proyecto

- **Nada de escrituras en el origen.** No añadas rutas de código que abran el
  dispositivo o la imagen original en modo escritura.
- **Los bloqueos duros no se saltan.** El modo experto puede revelar métodos
  desaconsejados, nunca habilitar N1–N4 con síntomas mecánicos o derivación a
  laboratorio.
- **SMART solo con evidencia.** Sin telemetría real, el estado es
  `SMART_UNAVAILABLE`/desconocido; nunca inventes «sana».
- **TypeScript estricto y catálogos tipados.** `i18n.es.ts` es la fuente de
  `MessageKey`; `i18n.en.ts` debe cubrir todas las claves.
- **Crates y acciones de terceros** requieren justificación y revisión. El motor
  usa `windows-sys` directamente; evita dependencias nuevas sin necesidad.
- **Sin secretos en el repositorio.** No subas `.env`, tokens, bases de datos de
  sesiones, imágenes de trabajo ni binarios de `release/`.

## Pull requests

1. Describe el problema y el impacto forense de la solución.
2. Incluye pruebas para la lógica nueva, especialmente si toca triaje, bloqueos,
   parsers o integridad.
3. Deja en verde `npm run lint`, `npm test`, `cargo fmt --check`,
   `cargo clippy --all-targets -- -D warnings` y `cargo test`.
4. Si cambias la interfaz, verifica en español e inglés y revisa el foco y las
   etiquetas ARIA.

## Licencia

Al contribuir aceptas que tu aportación se publique bajo la GNU GPL v3.0
(`GPL-3.0-only`).
