<div align="center">

**🌐 Language / Idioma:** [🇺🇸 English](#-english) | [🇪🇸 Español](#-español)

<img src="icon.png" alt="Zainder Recovery Pro" width="96">

# Zainder Recovery Pro
**Read-only forensic disk recovery and diagnostics for Windows**  
**Recuperación forense y diagnóstico de discos en solo lectura para Windows**

[![License: GPLv3](https://img.shields.io/badge/License-GPLv3-blue.svg?style=flat-square)](LICENSE)
[![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178C6?style=flat-square&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![Rust](https://img.shields.io/badge/Rust-1.80%2B-000000?style=flat-square&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Tauri](https://img.shields.io/badge/Tauri-2-FFC131?style=flat-square&logo=tauri&logoColor=black)](https://tauri.app/)
[![Platform](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D4?style=flat-square&logo=windows&logoColor=white)](#)

*Triaje SMART, análisis lógico, clonado sectorial, carving y derivación a laboratorio sin escribir jamás en el disco origen.*

<br>

<table>
  <tr>
    <td align="center"><a href="publicar/zainder_recovery_pro_captura_1.webp"><img src="publicar/zainder_recovery_pro_captura_1.webp" alt="Selección de discos detectados" width="380"></a></td>
    <td align="center"><a href="publicar/zainder_recovery_pro_captura_2.webp"><img src="publicar/zainder_recovery_pro_captura_2.webp" alt="Panel de métodos de recuperación" width="380"></a></td>
    <td align="center"><a href="publicar/zainder_recovery_pro_captura_3.webp"><img src="publicar/zainder_recovery_pro_captura_3.webp" alt="Explorador lógico y particiones" width="380"></a></td>
  </tr>
  <tr>
    <td align="center"><sub>Discos detectados</sub></td>
    <td align="center"><sub>Métodos de recuperación</sub></td>
    <td align="center"><sub>Explorador lógico</sub></td>
  </tr>
</table>

</div>

---

## 🇺🇸 English

[⬆️ Back to top / Volver arriba](#zainder-recovery-pro)

### 📖 Summary

**Zainder Recovery Pro** is a Windows desktop tool for **read-only forensic recovery and diagnostics**. The web interface is bundled into a Tauri binary and the whole engine (device reading, filesystem parsers, imaging and carving) runs in Rust against the Win32 API.

> **Safety principle:** the source device is always opened in strict read-only mode (`O_RDONLY`). The application never writes to the disk under analysis; it only writes to its own working directory.
>
> **Triage as advisor, methods as a panel and safety as a hard lock:** after Level 0 the app shows a panel with the available methods, with the recommended one highlighted. An *expert mode* can reveal discouraged methods, but it can **never** bypass a safety lock.

### ✨ Features

- **Level 0 · SMART triage:** disk health (reallocated/pending sectors, temperature, power-on hours, media errors) via ATA SMART and NVMe Health Log, BitLocker detection by volume signature (`-FVE-FS-`) and real TRIM capability query. Without real telemetry health is **unknown**, never an invented “healthy” state. Interface counters (UDMA CRC, command timeouts) are separated as cable/port advisories that do not escalate the route, WD/Seagate mechanical counters are named, and SATA SSDs are told apart from HDDs through `StorageDeviceSeekPenaltyProperty`. Warns when the source is mounted.
- **Methods panel with presets:** N1–N5 methods with the recommended one highlighted, *expert mode* for discouraged methods and four intent presets (“Deleted files”, “Disk won't mount”, “Making noise”, “Clone only”). With mechanical symptoms the only enabled method is lab referral (N5).
- **Level 1 · Logical analysis:** MBR/GPT partitions, NTFS (MFT), FAT32 and exFAT in read-only mode, with file view, hex/text preview and export of active and deleted files. Extraction reads each data run in 16 MiB chunks and writes/hashes in streaming mode. Includes deep scan for lost partitions and orphan `$MFT` records, raw ASCII/UTF-16LE/HEX search and a Shannon entropy map.
- **Level 2/3 · Sector imaging:** fast cloning and deep pass with recursive splitting, backoff retries, per-sector time budget, reverse reading and persistent resume map. Uses the real logical sector size (512 B or 4Kn), aborts on device disconnect instead of zero-filling and verifies source/clone SHA-256.
- **Level 4 · Carving:** signature reconstruction (17 types, including MP4, HEIC/HEIF and AVIF) scanning only unallocated space in overlapping 16 MiB windows, with progress, cancellation and a ZIP bundle with SHA-256 manifest.
- **Level 5 · Lab referral:** chain-of-custody record and referral with read stop.
- **Bilingual (ES/EN) and accessible UI:** light/dark theme, font size, dyslexia-friendly typography, WCAG 2.1 AA high contrast, and language/accessibility persisted across restarts (`data/preferences.json`). In-view stage navigation with no side ladder and no dead ends.
- **Runtime security:** internal API only on `127.0.0.1`, 256-bit session token, exact `Host`/`Origin` validation, strict CSP and fully offline operation.

### 🧭 Level workflow

| Level | View | What it does |
| :---: | :--- | :--- |
| **0** | Triage | Real SMART telemetry, BitLocker, TRIM, mounted volume and interface/mechanical advisories. |
| **1** | Logical explorer | MBR/GPT, NTFS, FAT32 and exFAT; recovery of active and deleted files. |
| **2–3** | Imaging | Fast and deep cloning with resume, retries and SHA-256 verification. |
| **4** | Carving | Signature reconstruction in unallocated space with ZIP package and manifest. |
| **5** | Lab | Read stop and referral with chain of custody. |

### 🗂️ Project structure

```text
Zainder-Recovery/
├── src/                    # React + TypeScript UI (N0–N5 views, i18n, preferences)
├── shared/contract.ts      # Contract shared by UI and engine
├── src-tauri/              # Rust engine (O_RDONLY open, parsers, imaging, carving, SMART)
│   └── src/
├── server/ , server.ts     # Node reference server for development (not distributed)
├── tests/                  # Frontend tests with node:test
├── publicar/               # Screenshots for documentation and publishing
├── .github/workflows/      # CI and release publishing
├── LICENSE                 # GNU GPL v3.0
├── SECURITY.md             # Private vulnerability channel and safety invariants
├── CONTRIBUTING.md         # Contribution guide
└── CHANGELOG.md            # Version history
```

### 🚀 Build and run

Requirements: Windows 10/11 x64, Node.js 22+, stable Rust ≥ 1.80 and WebView2. The app requests elevation (UAC) to open physical disks.

```powershell
# 1. Frontend dependencies
npm ci

# 2. Types, tests and UI build (Rust embeds dist/ with include_dir!)
npm run lint
npm test
npm run build

# 3. Engine tests and lints
npm run test:rust
npm run check:rust        # cargo fmt --check + clippy -D warnings

# 4. Package portable + NSIS installer
npm run build:app
```

Generated artifacts:

- `src-tauri/target/release/zainder-recovery-pro.exe` (portable)
- `src-tauri/target/release/bundle/nsis/*-setup.exe` (installer)

For web development with the Node reference server:

```powershell
npm run dev               # http://127.0.0.1:3000
```

### 🧪 Tests

```powershell
npm run lint              # strict TypeScript
npm test                  # frontend logic (node:test)
npm run test:rust         # engine suite
npm run check:rust        # formatting and clippy
```

Frontend tests cover stage navigation, method presets, triage localisation, preferences and donation links. The Rust suite includes a golden corpus with pinned SHA-256 hashes, deterministic fuzzing of parsers/deep scan/carving and an opt-in sparse image > 4 GiB test (two tests are ignored on purpose: one needs real hardware as administrator and the other ~4.3 GiB free).

### 🔒 Security

- The source is **always** opened with `O_RDONLY`; there is no write primitive against it.
- The internal HTTP server listens only on `127.0.0.1` on an ephemeral port, with a 256-bit token per launch and exact `Host`/`Origin` validation.
- A strict CSP is served together with `nosniff`, `no-referrer` and `X-Frame-Options: DENY`.
- The hard lock on N1–N4 with mechanical symptoms or lab referral is enforced in both UI and engine; expert mode cannot bypass it.

To report a vulnerability, follow [`SECURITY.md`](SECURITY.md). Do not open a public issue with exploitable details.

### ⚠️ Known limitations

- **No code signing:** Windows SmartScreen may warn. Always verify the SHA-256 published in the release.
- **BitLocker:** detected by volume signature, not decrypted and its unlock state is not queried.
- **SMART over USB:** many USB-SATA bridges do not forward SMART. If smartmontools is installed, `smartctl -a -j` is used as fallback (never bundled or downloaded), with a `-d sat` retry; without telemetry the state is unknown.
- **TRIM on SSD/NVMe:** freed blocks may read as zeros; deleted-file recovery is not guaranteed.
- **Mounted source:** a physical disk can be read even when its volumes are mounted, but Windows may write metadata; triage flags it with `MOUNTED_VOLUME`.
- **Imaging:** unrecoverable sectors are isolated in the map; the clone may contain zeros at those positions, explicitly marked.
- **Carving:** on encrypted volumes or corrupt tables it scans the whole source, so it may reconstruct artifacts still belonging to active files.
- **Language:** Rust engine messages and forensic/audit reports remain in Spanish; N0 triage is translated by stable codes.
- The goal is **read-only** diagnosis and recovery; it is not a substitute for a physical recovery lab.

### 📦 Distribution

Binaries are published as **GitHub Releases**; the `release/` folder is ignored by Git so executables are not versioned. Always download the portable binary or installer from the Releases page and verify its SHA-256:

```powershell
Get-FileHash .\ZainderRecoveryPro_1.0.0_x64_portable.exe -Algorithm SHA256
```

The release workflow (`.github/workflows/release.yml`) builds the portable binary, installer and `SHA256SUMS.txt` when a `v*` tag is pushed or when run manually. Current version hashes are kept in [`PENDIENTES.md`](PENDIENTES.md).

> **Upgrading from an older version:** fully close any Zainder Recovery Pro window before opening the new binary.

### 💙 Donations and collaboration

Zainder Recovery Pro is free, independent and ad-free. You can support the project in two ways:

- **PayPal:** from inside the app, under `⋯` → **Donations**, with suggested amounts of €5, €10 or €20 or any other amount. PayPal opens in a secure in-app payment window.
- **Email:** write to [zainder@zainder.com](mailto:zainder@zainder.com) to arrange a donation or collaborate on the project.

### 🧑‍💻 Credits and license

- **Development and support:** [zainder.com](https://zainder.com) · [zainder@zainder.com](mailto:zainder@zainder.com)
- **License:** **GNU General Public License v3.0 (GPL-3.0-only)** — see [`LICENSE`](LICENSE).
- **Documentation:** [`CHANGELOG.md`](CHANGELOG.md) · [`SECURITY.md`](SECURITY.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`DECISIONS.md`](DECISIONS.md) · [`PENDIENTES.md`](PENDIENTES.md)

---

## 🇪🇸 Español

[⬆️ Volver arriba / Back to top](#zainder-recovery-pro)

### 📖 Resumen

**Zainder Recovery Pro** es una herramienta de escritorio para Windows de **recuperación forense y diagnóstico de solo lectura**. La interfaz web se empaqueta en un binario Tauri y todo el motor (lectura de dispositivos, parsers de sistemas de archivos, imaging y carving) se ejecuta en Rust contra la API Win32.

> **Principio de seguridad:** el dispositivo origen se abre siempre en modo estricto de solo lectura (`O_RDONLY`). La aplicación no escribe en el disco que analiza; solo escribe en su propio directorio de trabajo.
>
> **Triaje como asesor, métodos como panel y seguridad como bloqueo duro:** tras el Nivel 0 se muestra un panel con los métodos disponibles, con el recomendado resaltado. Existe un *modo experto* para ver los métodos desaconsejados, pero **nunca** puede saltarse un bloqueo de seguridad.

### ✨ Características

- **Nivel 0 · Triaje SMART:** salud del disco (sectores reasignados/pendientes, temperatura, horas de uso, errores de medios) por ATA SMART y NVMe Health Log, detección de BitLocker por firma de volumen (`-FVE-FS-`) y consulta real de la capacidad TRIM. Sin telemetría real la salud es **desconocida**, nunca un estado «sana» inventado. Separa los contadores de interfaz ATA (CRC UDMA, timeouts) como aviso de cable/puerto sin escalar la ruta, nombra los contadores mecánicos de WD/Seagate y distingue SATA SSD de HDD mediante `StorageDeviceSeekPenaltyProperty`. Avisa cuando el origen está montado.
- **Panel de métodos con presets:** métodos N1–N5 con el recomendado resaltado, *modo experto* para revelar los desaconsejados y cuatro presets por intención («Archivos borrados», «El disco no monta», «Hace ruido», «Solo clonar»). Con síntomas mecánicos el único método habilitado es el laboratorio (N5).
- **Nivel 1 · Análisis lógico:** particiones MBR/GPT, NTFS (MFT), FAT32 y exFAT en solo lectura, con vista de archivos, vista previa hexadecimal/texto y exportación de archivos activos y borrados. La extracción lee cada *data run* por bloques de 16 MiB y escribe/hashea en streaming. Incluye escaneo profundo de particiones perdidas y registros `$MFT` huérfanos, buscador crudo ASCII/UTF-16LE/HEX y mapa de entropía Shannon.
- **Nivel 2/3 · Imaging sectorial:** clonado rápido y pasada profunda con división recursiva, reintentos con backoff, presupuesto de tiempo por sector, lectura inversa y mapa de reanudación persistente. Usa el tamaño de sector lógico real (512 B o 4Kn), aborta si el dispositivo se desconecta en lugar de rellenar con ceros y verifica SHA-256 origen/clon.
- **Nivel 4 · Carving:** reconstrucción por firmas (17 tipos, incluidos MP4, HEIC/HEIF y AVIF) recorriendo solo el espacio no asignado en ventanas solapadas de 16 MiB, con progreso, cancelación y paquete ZIP con manifiesto SHA-256.
- **Nivel 5 · Laboratorio:** registro de cadena de custodia y derivación con parada de lecturas.
- **Interfaz bilingüe (ES/EN) y accesible:** tema claro/oscuro, tamaño de letra, tipografía para dislexia, alto contraste WCAG 2.1 AA y persistencia de idioma y accesibilidad entre reinicios (`data/preferences.json`). Navegación de etapas dentro de cada vista, sin escalera lateral ni pantallas sin salida.
- **Seguridad del runtime:** API interna solo en `127.0.0.1`, token de sesión de 256 bits, validación exacta de `Host`/`Origin`, CSP estricta y funcionamiento sin conexión a Internet.

### 🧭 Flujo de niveles

| Nivel | Vista | Qué hace |
| :---: | :--- | :--- |
| **0** | Triaje | Telemetría SMART real, BitLocker, TRIM, volumen montado y avisos de interfaz/mecánicos. |
| **1** | Explorador lógico | MBR/GPT, NTFS, FAT32 y exFAT; recuperación de archivos activos y borrados. |
| **2–3** | Imagen | Clonado rápido y profundo con reanudación, reintentos y verificación SHA-256. |
| **4** | Carving | Reconstrucción por firmas en espacio no asignado con paquete ZIP y manifiesto. |
| **5** | Laboratorio | Parada de lecturas y derivación con cadena de custodia. |

### 🗂️ Estructura del proyecto

```text
Zainder-Recovery/
├── src/                    # Interfaz React + TypeScript (vistas N0–N5, i18n, preferencias)
├── shared/contract.ts      # Contrato compartido entre interfaz y motor
├── src-tauri/              # Motor Rust (apertura O_RDONLY, parsers, imaging, carving, SMART)
│   └── src/
├── server/ , server.ts     # Servidor Node de referencia para desarrollo (no se distribuye)
├── tests/                  # Pruebas del frontend con node:test
├── publicar/               # Capturas de pantalla para documentación y publicación
├── .github/workflows/      # Integración continua y publicación de releases
├── LICENSE                 # GNU GPL v3.0
├── SECURITY.md             # Canal privado de avisos e invariantes de seguridad
├── CONTRIBUTING.md         # Guía para contribuir
└── CHANGELOG.md            # Historial de versiones
```

### 🚀 Compilar y ejecutar

Requisitos: Windows 10/11 x64, Node.js 22+, Rust estable ≥ 1.80 y WebView2. La aplicación solicita elevación (UAC) para abrir discos físicos.

```powershell
# 1. Dependencias del frontend
npm ci

# 2. Tipos, pruebas y build de la interfaz (Rust embebe dist/ con include_dir!)
npm run lint
npm test
npm run build

# 3. Pruebas y lints del motor
npm run test:rust
npm run check:rust        # cargo fmt --check + clippy -D warnings

# 4. Empaquetar portable + instalador NSIS
npm run build:app
```

Artefactos generados:

- `src-tauri/target/release/zainder-recovery-pro.exe` (portable)
- `src-tauri/target/release/bundle/nsis/*-setup.exe` (instalador)

Para desarrollo web con el servidor de referencia en Node:

```powershell
npm run dev               # http://127.0.0.1:3000
```

### 🧪 Pruebas

```powershell
npm run lint              # TypeScript estricto
npm test                  # lógica del frontend (node:test)
npm run test:rust         # suite del motor
npm run check:rust        # formato y clippy
```

Las pruebas del frontend cubren navegación de etapas, presets de método, localización del triaje, preferencias y enlaces de donación. La suite Rust incluye corpus dorado con SHA-256 fijo, fuzzing determinista de parsers/escaneo profundo/carving y una prueba opt-in de imagen sparse > 4 GiB (dos pruebas ignoradas a propósito, una requiere hardware real con administrador y otra ~4,3 GiB libres).

### 🔒 Seguridad

- El origen se abre **siempre** en `O_RDONLY`; no existe ninguna primitiva de escritura sobre él.
- El servidor HTTP interno escucha solo en `127.0.0.1` en un puerto efímero, con un token de 256 bits por arranque y validación exacta de `Host`/`Origin`.
- Se sirve una CSP estricta junto con `nosniff`, `no-referrer` y `X-Frame-Options: DENY`.
- El bloqueo duro de N1–N4 con síntomas mecánicos o derivación a laboratorio se aplica en la interfaz y en el motor; el modo experto no lo salta.

Para reportar una vulnerabilidad, sigue [`SECURITY.md`](SECURITY.md). No abras un issue público con detalles explotables.

### ⚠️ Limitaciones conocidas

- **Sin firma de código:** Windows SmartScreen puede advertir. Verifica siempre el SHA-256 publicado en la release.
- **BitLocker:** se detecta por firma de volumen, no se descifra ni se consulta el estado de desbloqueo.
- **SMART por USB:** muchos puentes USB-SATA no reenvían SMART. Si el usuario tiene smartmontools instalado, se usa `smartctl -a -j` como respaldo (nunca se empaqueta ni se descarga), con reintento `-d sat`; si no hay telemetría, el estado es desconocido.
- **TRIM en SSD/NVMe:** los bloques liberados pueden devolver ceros; la recuperación de archivos borrados no está garantizada.
- **Origen montado:** se puede leer un disco aunque sus volúmenes estén montados, pero Windows puede escribir metadatos; el triaje lo marca con `MOUNTED_VOLUME`.
- **Imaging:** los sectores irrecuperables se aíslan en el mapa; el clon puede contener ceros en esas posiciones, indicadas explícitamente.
- **Carving:** en volúmenes cifrados o con tablas corruptas escanea el origen completo, por lo que puede reconstruir artefactos que sigan perteneciendo a archivos activos.
- **Idioma:** los mensajes del motor Rust y los informes forenses/auditoría permanecen en español; el triaje N0 se traduce por códigos estables.
- El objetivo es el diagnóstico y la recuperación **en solo lectura**; no sustituye a un laboratorio de recuperación física.

### 📦 Distribución

Los binarios se publican como **GitHub Release**; la carpeta `release/` está ignorada por Git para no versionar ejecutables. Descarga siempre el portable o el instalador desde la página de Releases y verifica su SHA-256:

```powershell
Get-FileHash .\ZainderRecoveryPro_1.0.0_x64_portable.exe -Algorithm SHA256
```

El flujo de release (`.github/workflows/release.yml`) construye portable, setup y `SHA256SUMS.txt` al empujar un tag `v*` o de forma manual. Los hashes de la versión actual se mantienen en [`PENDIENTES.md`](PENDIENTES.md).

> **Actualizar desde una versión anterior:** cierra por completo cualquier ventana de Zainder Recovery Pro antes de abrir el binario nuevo.

### 💙 Donaciones y colaboración

Zainder Recovery Pro es gratuito, independiente y sin anuncios. Puedes apoyar el proyecto de dos formas:

- **PayPal:** desde la propia aplicación, en el menú `⋯` → **Donaciones**, con importes sugeridos de 5 €, 10 € o 20 € u otra cantidad libre. PayPal se abre en una ventana de pago segura dentro de la aplicación.
- **Email:** escribe a [zainder@zainder.com](mailto:zainder@zainder.com) para acordar una donación o colaborar en el proyecto.

### 🧑‍💻 Créditos y licencia

- **Desarrollo y soporte:** [zainder.com](https://zainder.com) · [zainder@zainder.com](mailto:zainder@zainder.com)
- **Licencia:** **GNU General Public License v3.0 (GPL-3.0-only)** — consulta [`LICENSE`](LICENSE).
- **Documentación:** [`CHANGELOG.md`](CHANGELOG.md) · [`SECURITY.md`](SECURITY.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`DECISIONS.md`](DECISIONS.md) · [`PENDIENTES.md`](PENDIENTES.md)
