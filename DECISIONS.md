# Registro de Decisiones Arquitectónicas (DECISIONS.md)

Este documento registra las decisiones técnicas, de seguridad, licenciamiento y diseño de **Zainder Recovery Pro**.

> **Nota (2026-12-11):** el prototipo nativo `windows-native/` (motor Rust + UI WPF) se retiró por estar superado por la aplicación Tauri actual. Las referencias a WPF/Named Pipes se conservan como contexto histórico de las decisiones.

---

## ADR-001: Separación estricta UI no elevada vs. Motor aislado de Solo Lectura
- **Decisión**: El motor de análisis y acceso a bloques corre como un **proceso separado** (`server/engine/workerProcess.ts`) invocado por la capa de servicio mediante mensajes JSON-RPC versionados (`CONTRACT_VERSION = "1.0.0"` en `shared/contract.ts`).
- **Justificación**:
  - Mantiene el principio de mínimo privilegio: en el despliegue nativo de Windows 10/11, la interfaz de usuario (WPF/.NET 8) corre sin elevación, mientras que únicamente el proceso motor solicita elevación bajo demanda para abrir `\\.\PhysicalDriveN` con `GENERIC_READ` (`FILE_SHARE_READ | FILE_SHARE_WRITE`).
  - Permite cancelar operaciones en curso (`CancelOperation`), transmitir progreso en tiempo real (`EngineProgressEvent` sobre Named Pipes / SSE) y aislar cualquier fallo de parsing fuera del proceso de interfaz.
- **Portabilidad Windows 11**: El contrato JSON-RPC v1.0.0 definido en `shared/contract.ts` está diseñado para mapearse 1:1 a Named Pipes (`\\.\pipe\SectorGuardEngine_v1`) entre un cliente C# .NET 8 WPF y un motor nativo en Rust.

## ADR-002: Lenguaje del motor nativo (Justificación Rust vs C++ en destino Windows) y Runtime actual
- **Decisión para el motor nativo objetivo**: **Rust** es la opción principal recomendada sobre C++ para el binario independiente de Windows, porque garantiza seguridad de memoria en parsers binarios de estructuras potencialmente corruptas (sin buffer overflows ni use-after-free) manteniendo FFI directa y cero-overhead sobre `windows-sys` (`CreateFileW`, `DeviceIoControl`).
- **Adaptación verificable en este entorno Linux**: Dado que el contenedor de ejecución actual corre sobre Linux sin los toolchains `dotnet` ni `cargo` instalados, el motor en esta fase se implementa en **TypeScript estricto sobre Node.js en proceso hijo aislado**, ejecutando parsing binario real byte a byte con `Buffer`/`DataView` sobre imágenes de disco `.img` y persistencia real en SQLite.

## ADR-003: Regla innegociable de Solo Lectura y destino separado
- **Decisión**:
  - `ReadOnlyBlockDevice` abre todo archivo o dispositivo origen estrictamente en modo `'r'` (`O_RDONLY`) y solo expone primitivas de lectura (`readAt`, `readSectors`).
  - No existe ninguna primitiva de escritura sobre el origen ni invocación a herramientas destructivas como `chkdsk /f`.
  - Toda operación de lectura registra entrada en la tabla `audit_logs` de SQLite (offset LBA, longitud, operación y resultado).
  - La recuperación/extracción de archivos exige validar que el directorio de destino (`data/recovered/<sessionId>/`) sea distinto al directorio/archivo de origen (`DESTINATION_SAME_AS_SOURCE`), calculando SHA-256 de verificación de cada archivo extraído.

## ADR-004: Licencia del proyecto y auditoría de dependencias
- **Decisión**: El proyecto se publica bajo **GNU GPL v3.0 (`GPL-3.0-only`)**. No se copia ni enlaza código de terceros bajo GPL (como `ddrescue`, `TestDisk`/`PhotoRec` o código GPLv2/v3 ajeno): la GPL del proyecto no obliga a contaminar el resto del ecosistema, y todas las dependencias siguen siendo permisivas. Todos los parsers binarios (`MBR/EBR/GPT`, `NTFS $MFT/$Boot`, `FAT32 BPB/FAT/LFN`, `exFAT VBR/EntrySet`) están implementados desde cero con verificación estricta de límites.
- **Auditoría de dependencias**:

| Paquete / Componente | Uso | Licencia | Implicación de distribución |
| :--- | :--- | :--- | :--- |
| `react`, `react-dom` | Interfaz gráfica asistente | MIT | Uso y distribución comercial/cerrada permitida conservando aviso de copyright |
| `express` | Servidor API y puente SSE | MIT | Permisiva sin copyleft |
| `better-sqlite3` | Persistencia local SQLite | MIT | Permisiva sin copyleft (SQLite core es Dominio Público) |
| `multer` | Carga controlada de imágenes `.img`/`.dd` | MIT | Permisiva sin copyleft |
| `lucide-react` | Iconografía funcional | ISC | Permisiva equivalente a MIT |
| `tailwindcss` | Estilos UI | MIT | Permisiva sin copyleft |
| Parsers propios (`server/engine/parsers/*`) | MBR/GPT, NTFS, FAT32, exFAT | Propia / GPL-3.0-only | Sin dependencias GPL ni externas de terceros |

## ADR-005: Robustez de parsers ante estructuras dañadas y prevención de bucles infinitos
- **Decisión**:
  - **MBR / EBR**: Conjunto `visitedEbrLbas` y tope de profundidad (`MAX_EBR_CHAIN = 64`) para evitar ciclos infinitos en tablas extendidas corruptas.
  - **GPT**: Validación de firma `EFI PART`, verificación CRC32 de cabecera y tabla de particiones, y acotación de `startLba`/`endLba` frente al tamaño real del dispositivo.
  - **NTFS**: Verificación de `FILE` magic, validación de límites del *Update Sequence Array (USA)* antes de aplicar fixups, decodificación segura de *data runs* con tope de extents (`MAX_DATA_RUNS = 2048`) y detección de ciclos en resolución de `parentRecordNumber`.
  - **FAT32 / exFAT**: Conjunto `visitedClusters` y límite de cadena (`MAX_CLUSTER_CHAIN = 100_000`) para cortar instantáneamente cadenas FAT cíclicas maliciosas o corruptas, registrando advertencias diagnósticas sin abortar la sesión.

## ADR-006: Diseño preparado para Niveles 2–5 sin reescribir Nivel 0–1
- **Decisión**: El estado de sesión en SQLite y el enumerado `RecommendedRoute` en `shared/contract.ts` ya modelan `LEVEL_2_FAST_IMAGE`, `LEVEL_3_DEEP_IMAGE` y `LEVEL_5_LAB_REFERRAL`. Los futuros módulos de imagen por mapa de sectores (Nivel 2), lectura inversa/reintentos (Nivel 3) y carving sobre imagen (Nivel 4) solo añadirán nuevas operaciones al enum `EngineOperationName` consumiendo la misma abstracción `ReadOnlyBlockDevice` y la misma tabla `audit_logs`.

## ADR-007: Detección de colisión de clústeres y custodia SHA-256
- **Decisión**:
  - Todo análisis lógico de Nivel 1 contrasta los *data runs* de archivos borrados no residentes contra los rangos físicos ocupados por archivos activos dentro de la misma partición (`server/engine/parsers/clusterCollision.ts`). Si existe colisión parcial o total, la recuperabilidad se degrada explícitamente a `BAJA` o `NULA` sin prometer recuperación íntegra.
  - Al iniciar el triaje de Nivel 0 se registra el hash SHA-256 de la imagen origen (`HASH_BASELINE_SHA256`), permitiendo verificar en cualquier punto de la sesión (`VerifySourceIntegrity`) que cero bytes fueron alterados y generando un manifiesto SHA-256 en las exportaciones por lote `.zip`.
