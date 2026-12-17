# Pendientes de implementar — Zainder Recovery Pro

Última actualización: **2026-12-17**

Este archivo registra lo que falta para convertir el port en una herramienta de
recuperación profesional. Cada entrada indica **qué** falta, **por qué** es
necesario y una **prioridad** orientativa.

## Preparación para publicar en GitHub (2026-12-16)

- [x] **Metadatos del proyecto**: `package.json` pasa a
  `zainder-recovery-pro` 1.0.0 con descripción, `license: GPL-3.0-only`,
  `author: zainder.com`, `engines.node >= 22` y scripts nuevos `test:rust`,
  `check:rust`, `build:app` y `clean` multiplataforma. `package-lock.json`
  regenerado con el nombre nuevo y scripts de instalación aprobados de forma
  explícita (`better-sqlite3`, `esbuild`).
- [x] **Licencia y documentos**: `LICENSE` con el texto oficial de GNU GPL v3.0,
  `SECURITY.md` con el canal privado de avisos e invariantes de seguridad,
  `CONTRIBUTING.md` con requisitos, reglas forenses y checklist de PR, y
  `CHANGELOG.md` con el historial de 1.0.0.
- [x] **Limpieza de plantilla**: se retiran `@google/genai`, `motion`,
  `autoprefixer` y `esbuild` raíz; se elimina el plugin de assets muerto, el
  alias `@/*`, las opciones de decoradores y el HMR/alias heredados de AI
  Studio. `.env.example` documenta solo `PORT`, `SECONDARY_PORT`, `HOST` y
  `NODE_ENV`. El servidor de desarrollo escucha en `127.0.0.1` por defecto y sus
  logs usan el nombre del producto.
- [x] **Higiene del repositorio**: `.gitignore` cubre `data/`, `release/`,
  `coverage/`, `*.tsbuildinfo` y `SHA256SUMS.txt`; `.gitattributes` normaliza
  LF y marca binarios y lock. `index.html` declara icono y `theme-color`.
- [x] **CI y release**: `ci.yml` ejecuta tipos, pruebas del frontend, build,
  `rustfmt`, clippy, pruebas del motor y empaqueta en Windows; `release.yml`
  construye y publica portable, setup y `SHA256SUMS.txt` al empujar un tag `v*`
  o a mano, sin firmar (pendiente de certificado).
- [x] **README de publicación**: un único `README.md` bilingüe con menú de
  idiomas al principio (`#-english` / `#-español`), cabecera centrada con logo
  e insignias, tabla de capturas y secciones completas en inglés y español:
  resumen, características, flujo de niveles, estructura, compilación, pruebas,
  seguridad, limitaciones, distribución, donaciones, créditos y enlaces a
  `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `DECISIONS.md` y
  `PENDIENTES.md`.
- [x] **Capturas para publicar**: tres capturas reales de la aplicación en
  `publicar/` (`zainder_recovery_pro_captura_1.webp` de discos detectados,
  `_2.webp` del panel de métodos y `_3.webp` del explorador lógico), tomadas a
  1440×900 y enlazadas desde el README único.
- [x] **Donaciones y colaboración funcionales**: se adapta el flujo de PayPal de
  SuperAging (`src/donation.ts`): enlace `_xclick` con
  `business=zainder@zainder.com`, importes sugeridos 5/10/20 € y cantidad libre,
  más el email `zainder@zainder.com` para donar o colaborar. El menú `⋯` →
  Donaciones ya no muestra «Próximamente». Regresiones en
  `tests/donation.test.ts` (3 pruebas).
- [x] **Ventana de pago integrada de PayPal (2026-12-17)**: en Tauri el enlace
  `target="_blank"` no abría nada porque la WebView deniega ventanas nuevas por
  defecto. `src-tauri/src/main.rs` incorpora el equivalente de
  `win:open-payment`/`shell.openExternal` de SuperAging: `on_new_window` abre
  PayPal en una ventana hija propiedad de la principal (560×800, reutilizable y
  con navegación actualizada al cambiar el importe) solo para hosts oficiales
  `https` de `paypal.com`, `paypal.es` y `paypal.me`; el resto de enlaces
  `http`/`https`/`mailto` se abren con `ShellExecuteW` en el navegador o cliente
  de correo del sistema. `on_navigation` impide que la ventana principal salga
  de su propio origen y delega el enlace fuera. Pruebas nuevas en `main.rs`
  (2). Verificado en la app de escritorio real con WebView2/CDP: «Donar con
  PayPal» con 20 € abre el pago oficial de PayPal en la ventana integrada y un
  segundo clic con 5 € reutiliza la misma ventana actualizando `amount=5.00`.
- [x] **Validación de la pasada**: `npm run lint`, `npm test` **36/36**,
  `npm run build`, `cargo fmt --check`, `cargo clippy --all-targets -- -D
  warnings`, `cargo test --all-targets` **148 pasan / 2 ignoradas**,
  `npx tauri build` y prueba real de la ventana de PayPal en escritorio.

## Publicación en GitHub (2026-12-17)

- [x] **Subida inicial**: repositorio público
  `https://github.com/tijuinem/Zainder-Recovery-Pro`, rama `main`, commit
  `b3702c2` con 148 archivos. Quedan fuera del historial `data/`, `release/`,
  `node_modules/`, `dist/` y `src-tauri/target/` por `.gitignore`.
- [x] **Arreglo de CI**: el primer workflow falló en `npm ci` porque npm lanza
  el `node-gyp rebuild` implícito de `better-sqlite3` y los runners con Visual
  Studio 18 no son reconocidos por node-gyp 11. El paquete ya incluye binarios
  precompilados `win32-x64`, así que CI y Release instalan con
  `npm ci --ignore-scripts`. Verificado en local con Node 22.24.0/npm 10.9.9:
  instalación, `npm test` **36/36** y `npm run build` correctos sin compilar
  `better-sqlite3`.
- [x] **Acciones actualizadas**: `actions/checkout`, `actions/setup-node` y
  `actions/upload-artifact` pasan a `v7` para eliminar el aviso de Node.js 20
  obsoleto en los runners.
- [x] **Arreglo de rutas con nombre corto 8.3**: con `npm ci` ya resuelto, las
  pruebas Rust fallaron en CI (9 de 149) con `BOUNDS_EXCEEDED` en tests que
  escriben en `%TEMP%`. En los runners `%TEMP%` usa el nombre corto 8.3
  (`C:\Users\RUNNER~1\...`): `resolve_path` canonicalizaba la base al nombre
  largo, pero un hijo aún inexistente conservaba la grafía corta y
  `ensure_path_inside_base` lo rechazaba. Ahora `resolve_path` canonicaliza el
  ancestro existente más profundo y conserva el sufijo, y la contención compara
  componentes sin distinguir mayúsculas en Windows. Nueva regresión
  `ensure_path_inside_base_accepts_alternative_case_of_existing_base`; las
  pruebas se validaron con `TEMP`/`TMP` apuntando a una ruta corta 8.3 real
  (**149 pasan / 2 ignoradas**).
- [x] **CI en verde confirmado (2026-12-17)**: run #3 de GitHub Actions sobre
  `main` (`ac44fe1`) en `success` y sin anotaciones: `npm ci --ignore-scripts`,
  lint, `npm test` 36/36, build del frontend, `cargo fmt --check`, clippy,
  `cargo test` (**149 pasan / 2 ignoradas**), `npx tauri build`, checksums y
  subida de artefactos. Verificado por el usuario en GitHub.

## Hecho en la pasada del 2026-12-15

- [x] **Atributos ATA de interfaz y mecánica (WD/Seagate)** (2026-12-15):
  `ata_attribute_meta` nombra y clasifica `Spin_Retry_Count` (10) y
  `Calibration_Retry_Count` (11) como críticos, `End-to-End_Error` (184) como
  crítico, `Command_Timeout` (188) y `UDMA_CRC_Error_Count` (199) como
  precaución. También añade nombres legibles para `Start_Stop_Count` (4),
  `Power_Cycle_Count` (12), `Power-Off_Retract_Count` (192) y
  `Load_Cycle_Count` (193), este último con aviso conservador a partir de
  300 000 ciclos. Regresión en `ata_interface_and_mechanical_attributes_are_classified`.
- [x] **Aviso `INTERFACE_ERRORS` sin escalar la ruta** (2026-12-15): los CRC
  UDMA y los timeouts de comando generan un aviso de cable/puerto/alimentación/
  puente USB. El riesgo global baja como máximo a `PRECAUCION`; no cambia
  `recommendedRoute`, no exige aceptación explícita y no oculta el aviso de
  sectores dañados si coexisten. Localizado ES/EN por código estable, con
  paridad en `server/engine/triage.ts` y prueba frontend.
- [x] **`Critical_Warning` NVMe decodificado** (2026-12-15): los bits del Health
  Log se convierten en nombres como
  `Critical_Warning (available_spare_below_threshold, reliability_degraded)` en
  lugar de un número opaco. El valor se limita a 0..255 antes de decodificarlo.
  Regresión en `nvme_critical_warning_bits_are_named`.
- [x] **SATA SSD vs HDD por seek penalty** (2026-12-15): la enumeración consulta
  `IOCTL_STORAGE_QUERY_PROPERTY` /
  `StorageDeviceSeekPenaltyProperty` junto al tamaño de sector en una sola
  apertura (`probe_storage_traits`). Un dispositivo SATA/desconocido que no
  incurre en penalización de búsqueda se clasifica como `SATA_SSD`, lo que
  activa las advertencias de TRIM y el tratamiento de ceros liberados en
  imaging. NVMe, USB y SD no se reclasifican. Regresión en
  `seek_penalty_refines_only_sata_unknown_devices`.
- [x] **Validación** (2026-12-15): `cargo fmt --check`, `cargo clippy
  --all-targets -- -D warnings`, `cargo test` **146 en verde / 2 ignoradas**,
  `npm run lint`, `npm test` **28/28**, `npm run build`, `npx tauri build`.
- [x] **Presets por intención en el panel de métodos** (2026-12-15): cuatro
  botones («Archivos borrados», «El disco no monta», «Hace ruido», «Solo
  clonar») sugieren el método adecuado con una insignia «Para tu objetivo» y una
  línea de ayuda. No cambian los bloqueos: con ruido la sugerencia es siempre el
  laboratorio, y con parada de seguridad cualquier objetivo cae en N5. Lógica en
  `suggestMethodForIntent()` con regresión en
  `los presets por intención sugieren un método seguro sin saltarse bloqueos`.
- [x] **Aviso `SMART_SOURCE_SMARTCTL` localizado ES/EN** (2026-12-15): cuando el
  respaldo `smartctl` aporta la telemetría, el título y la explicación se
  traducen por su código estable en vez de mostrar el texto del motor. Regresión
  en `el aviso de smartctl se traduce por su código estable`.
- [x] **Escalera lateral «Flujo escalonado de riesgo» eliminada** (2026-12-16): el
  panel derecho y el grid de dos columnas desaparecen. Cada vista incorpora una
  tira de etapas (`StageNav`) con N0–N5 que permite ir a triaje, explorador,
  imaging, carving y laboratorio sin saltarse bloqueos: con síntomas mecánicos
  N1–N4 siguen deshabilitados y solo queda N5. La vista de imagen se rotula
  «N2–N3» porque cubre la imagen rápida y la profunda. El progreso y el botón de
  cancelar/verificación se mueven a una barra compacta sobre el contenido, y la
  política O_RDONLY queda como pie de página del asistente. Las etapas bloqueadas
  muestran un aviso `role="note"` y un `aria-label` explicativo. Se eliminan las
  claves `rail.*` sin uso y se conserva `rail.level`/`rail.statusRecommended`.
  La lógica de estados se extrae a `buildStageNavItems()` en `src/stageNav.ts`,
  con regresiones en `tests/stageNav.test.ts` (5 pruebas). Validación:
  `npm run lint`, `npm test` **33/33**, `npm run build`, `npx tauri build`.
- [x] **Verificación en navegador sin escalera** (2026-12-16): en HDD sano, el
  explorador muestra la tira compacta en una sola fila con N1 actual y «N2–N3»
  para imaging, y permite recorrer N2, N4, N5 y volver a N0; el triaje mantiene
  el panel de métodos como navegación y no muestra el panel lateral. En HDD con
  síntomas mecánicos, la tira del laboratorio deshabilita N1–N4, muestra el aviso
  «N1–N4 bloqueados por seguridad» y conserva la parada. La barra de operación
  aparece al iniciar el análisis con su botón «Cancelar operación». Verificado en
  español e inglés y sin errores de consola.
- [x] **Verificación en navegador de los presets** (2026-12-15): HDD sano →
  «Archivos borrados» sugiere N1, «El disco no monta» N3, «Solo clonar» N2 y
  «Hace ruido» N5; HDD con síntomas mecánicos → cualquier preset sugiere N5 y se
  mantiene la parada de seguridad. Verificado en español e inglés.
- [x] **Release** (2026-12-17): portable **10.515.968 B**
  `BD99965F72523EA68112041E7456AB9C12BC96E29C028A3BB3AD21736C069D08`;
  setup **3.047.600 B**
  `70A34511AB5B984698A082586C475C1C1DEAF62F1CBDEA4C39D7BAC0B08559E8`.
- [x] **Verificación en navegador del panel de métodos** (2026-12-15): HDD sano
  con N1 «Recomendado» y todos los métodos habilitados; HDD degradado con N3
  «Recomendado», carving desaconsejado y bloqueado hasta activar el modo experto
  (el N1 exige aceptar el riesgo); HDD con síntomas mecánicos con «Parada de
  seguridad», N1–N4 bloqueados y N5 habilitado, sin que el modo experto los
  desbloquee. Verificado en español e inglés.
- [x] **Verificación en navegador** (2026-12-15): con atributos 199/188
  inyectados en la respuesta de triaje, el aviso aparece en español
  («Errores de interfaz/cable (CRC 9 · timeouts de comando 4)») y en inglés
  («Interface/cable errors (CRC 9 · command timeouts 4)»), el riesgo global
  muestra «Precaución/Caution», la ruta sigue en Nivel 1 y no se exige
  aceptación de riesgo. La tabla SMART lista los atributos 0xC7 y 0xBC.
- [x] **Modelo híbrido: triaje asesor + panel de métodos + bloqueo duro**
  (2026-12-15): tras el Nivel 0, `TriageView` muestra un panel con cinco
  métodos (análisis lógico N1, imagen rápida N2, imagen profunda N3, carving N4
  y laboratorio N5). El método que coincide con `recommendedRoute` se resalta;
  el carving sobre el original queda desaconsejado cuando el triaje recomienda
  una imagen y se revela con el *modo experto*. Si el triaje pidió parar por
  síntomas mecánicos, el bloqueo es duro: N1–N4 quedan deshabilitados, solo N5
  está disponible y el modo experto no lo desbloquea. La escalera derecha pasa
  a ser una guía de exposición, no la única navegación. La lógica de estados
  vive en `recoveryMethods()` con regresión en
  `el panel de métodos destaca la ruta y aplica bloqueos duros y suaves`.

## Hecho en la pasada del 2026-12-14

- [x] **Consulta SMART real en hardware** (2026-12-14): la condición usaba
  `profile.is_none()` como discriminante, pero la enumeración crea un perfil por
  defecto también para los discos reales, así que todo el hardware se saltaba
  la consulta y mostraba salud desconocida. Ahora
  `should_query_hardware_smart(is_raw_device, is_sample_lab_image)` consulta ATA
  SMART / NVMe Health Log / TRIM en `\\.\PhysicalDriveN`, `\\.\X:` y `/dev/...`,
  conserva el SMART simulado de las muestras y, si el puente/RAID no expone
  datos, deja `smart_supported=false` en lugar de inventar un estado nominal.
  Regresión añadida.
- [x] **Huella base omitida cuando el triaje pide parar** (2026-12-14): si hay
  síntomas mecánicos o la ruta recomendada es Nivel 5, ya no se hashean hasta
  64 MiB después de recomendar detener la unidad. Se registra
  `HASH_BASELINE_SKIPPED` en la auditoría y la imagen posterior, si se realiza,
  calcula su propia huella cuando sea seguro. Regresión añadida.
- [x] **Tamaño de sector real, no 512 asumido** (2026-12-14): la enumeración
  consulta `IOCTL_DISK_GET_DRIVE_GEOMETRY` (`probe_sector_size`) y
  `effective_sector_size` prioriza el valor explícito >= 512, luego el informado
  por el SO y, si no hay dato, 512. Las unidades 4Kn exponen 4096, así que ya no
  se desalinean GPT, NTFS, las particiones ni los mapas de imagen. Regresiones
  en `read_only.rs` y `system_drives.rs`.
- [x] **Aviso de volumen montado** (2026-12-14): los discos físicos exponen su
  primera letra montada (`first_mounted_letter`, `mountPoint`) y el triaje añade
  `MOUNTED_VOLUME` (precaución) explicando que Windows puede escribir metadatos
  mientras se lee el disco completo y recomendando un bloqueador de escritura o
  desconectar la unidad. Localizado ES/EN por código estable, con paridad en
  `server/engine/triage.ts`. Probado en navegador: el aviso aparece en ambos
  idiomas con la letra real y las muestras de laboratorio sin montaje no lo
  muestran.
- [x] **Validación** (2026-12-14): `cargo fmt --check`, `cargo clippy
  --all-targets -- -D warnings`, `cargo test` **142 en verde / 2 ignoradas**,
  `npm run lint`, `npm test` **24/24**, `npm run build`, `npx tauri build`.

## Hecho en la pasada del 2026-12-06, 2026-12-07, 2026-12-08, 2026-12-09, 2026-12-10 y 2026-12-11

- [x] **Canal seguro de la WebView reparado (causa raíz)** (2026-12-11): el
  script de arranque se generaba con `BOOTSTRAP.replace("__ZAINDER_TOKEN__",
  literal)`, pero ese mismo identificador formaba parte de
  `window.__ZAINDER_TOKEN__` y `window.__ZAINDER_ORIGIN__`. La sustitución global
  corrompía el código a `window."<token>" = ...`, un `SyntaxError` que impedía
  ejecutar el IIFE completo y dejaba la página sin token (`__ZAINDER_TOKEN__` y
  `__zainderWithToken` ausentes, de ahí «No se pudo inicializar el canal
  seguro»). Ahora los marcadores son `__ZAINDER_TOKEN_LITERAL__` y
  `__ZAINDER_ORIGIN_LITERAL__`, distintos de los nombres de propiedad, y la
  prueba unitaria comprueba que las propiedades sobreviven. Verificado en la
  WebView real vía CDP: token de 64 caracteres, origen inyectado correcto y
  `__zainderWithToken` de tipo `function`. **Importante:** hay que cerrar
  cualquier instancia antigua (incluida la elevada) antes de abrir el binario
  nuevo; el aviso persistía porque seguía viva una ventana del build anterior.
- [x] **Selector de discos más intuitivo** (2026-12-11): la pantalla de inicio
  agrupa los orígenes en «Disco del sistema operativo», «Discos de datos»,
  «Discos externos» e «Imágenes y muestras», en ese orden. El backend clasifica
  cada disco con `Get-Disk` (`IsSystem`/`IsBoot` y `BusType`) y expone
  `deviceRole`; los volúmenes montados se deduplican cuando su disco físico ya
  está listado. Se retiró el botón permanente «Ejecutar triaje Nivel 0»: ahora
  los discos aparecen plegados y, al hacer clic, se despliegan sus particiones
  (obtenidas con `Get-Partition`) y las acciones para empezar a trabajar.
  Añadido el conmutador «Mostrar objetos ocultos», desmarcado por defecto, que
  revela las particiones del sistema sin letra de unidad (EFI, MSR,
  recuperación) y la tabla de volúmenes. Regresión Rust para la clasificación
  de roles y la deserialización de particiones ocultas.
- [x] **Refresco visual de la pantalla de inicio** (2026-12-12): el «Flujo
  escalonado de riesgo» queda fijado a la derecha (sticky en escritorio) y la
  columna izquierda se centra en mostrar los discos descubiertos. «Discos
  detectados» actúa como cabecera H1, con icono grande, tipografía mayor y
  fondo azul tenue; los grupos («Disco del sistema operativo», «Discos de
  datos», etc.) se muestran como H2 indentados, con icono algo menor y color
  propio por rol (azul, verde, ámbar o violeta). Los discos hijos quedan un
  nivel más adentro. La navegación superior también usa iconos con tonos
  discretos, y las particiones muestran puntos de estado. Se mantiene la
  estética sobria y el contraste AA.
- [x] **Menú superior de idioma y opciones** (2026-12-13): en la esquina
  superior derecha se añadió la etiqueta «Idioma» (ES) y un selector de tres
  puntos con «Créditos», «Accesibilidad» y «Donaciones». Créditos muestra la
  licencia GPL 3.0 y el desarrollo por `zainder.com`. Accesibilidad permite
  cambiar entre tema claro/oscuro, tamaño de letra (normal, grande y muy
  grande), tipografía para dislexia y alta intensidad con contraste reforzado
  (WCAG 2.1 AA); las preferencias se guardan en `localStorage`. Donaciones
  queda como espacio reservado («Próximamente»; ampliado el 2026-12-16 con
  PayPal y email). El menú se cierra con Escape o al hacer clic fuera.
- [x] **Interfaz bilingüe español / inglés** (2026-12-13): el control «Idioma»
  pasa a ser un selector real (ES/EN, `role="menuitemradio"`) que cambia toda la
  interfaz en caliente, actualiza `<html lang>` y el título del documento, y
  persiste la elección en `localStorage` (`zainder.locale`). Los catálogos se
  separaron en `src/i18n.es.ts` y `src/i18n.en.ts`: el inglés está tipado como
  `Record<keyof typeof es, string>`, así que una clave que falte o sobre rompe
  `tsc`. También se añadió la nota de que el Nivel 1 es un recuperador básico
  («Recuperador básico de archivos» en la escalera y «Análisis lógico y
  recuperación» en el botón de continuar). Los mensajes del motor Rust siguen
  en español por ser datos del motor.
- [x] **Persistencia de idioma y accesibilidad entre reinicios** (2026-12-13):
  `localStorage` no sobrevive porque la WebView se carga desde
  `http://127.0.0.1:<puerto aleatorio>` y cada arranque estrena origen. Se añadió
  `GET/PUT /api/preferences` (Rust y servidor de desarrollo) que guarda
  `data/preferences.json` con escritura atómica, validación estricta de valores
  y límite de 16 KiB; `src/preferences.ts` recupera y guarda el documento, y
  `App.tsx` no escribe hasta terminar la carga para no sobrescribir el archivo
  con los valores por defecto. Probado en navegador: tema oscuro, tamaño muy
  grande, dislexia, alto contraste e inglés se restauran tras limpiar
  `localStorage` y recargar. Añadidas dos pruebas Rust (ida y vuelta + rechazo
  de valores y archivos sobredimensionados).
- [x] **Teclado y foco en los menús de cabecera** (2026-12-13): el selector de
  idioma y el menú de opciones ahora siguen el patrón ARIA de menús: el foco
  entra en el primer elemento al abrirse, las flechas recorren las opciones con
  vuelta circular, `Home`/`End` saltan a los extremos y `Tab` cierra el menú
  devolviendo el foco al botón. `Escape` también cierra y devuelve el foco; los
  subpaneles usan `role="dialog"` y al abrirlos el foco pasa a «Volver al menú».
  Se añadió `aria-controls` a ambos disparadores y un botón **Restablecer
  accesibilidad** que vuelve a tema claro, letra normal, tipografía estándar y
  contraste normal, con la preferencia guardada. Probado en navegador con
  eventos de teclado reales: flechas, Home/End, Escape, Tab, foco en subpanel y
  reset.

- [x] **Extracción de archivos recuperados por chunks** (corrige truncamiento
  silencioso): `extract_ntfs_file_content` y `extract_cluster_runs_content`
  pedían el `data run` completo en una sola lectura, pero el dispositivo topa
  cada lectura a 16 MiB; un run mayor se truncaba y el archivo se exportaba
  incompleto. Ahora `stream_ntfs_file_content`/`stream_cluster_runs_content`
  recorren cada run hasta agotarlo, con bloques de 16 MiB.
- [x] **Exportación en streaming**: la exportación de un archivo escribe a disco
  y calcula SHA-256 por chunks (sin materializar el archivo en RAM); si falla a
  mitad, borra el archivo parcial y no deja un hash engañoso. La vista previa
  retiene solo los primeros 4 KiB pero hashea el contenido completo por
  streaming.
- [x] **ZIP en streaming**: recuperación múltiple y paquete de carving escriben
  el ZIP directamente al destino con `ZipStreamWriter`, sin acumular todos los
  archivos ni el archivo comprimido en memoria. El `fileCount` y el mensaje de
  auditoría cuentan solo los archivos realmente escritos (los directorios se
  omiten).
- [x] **Carving sobre todo el origen** (corrige cobertura incompleta): el
  Nivel 4 solo leía los primeros 16 MiB del dispositivo, aunque la interfaz lo
  describía como reconstrucción por firmas. Ahora recorre todo el origen en
  ventanas de 16 MiB con 4 MiB de solape (el tamaño máximo de artefacto), de
  modo que ningún artefacto de hasta 4 MiB se pierde entre ventanas. Añade
  progreso real por ventana y conserva la cancelación. Regresiones: imagen de
  20 MiB con un PNG en el MiB 18 debe encontrarse, y otra de 32 MiB con PNG en
  1 MiB, 13 MiB (zona de solape) y 16 MiB − 512 (cruce de ventana) debe
  devolver exactamente esos tres offsets, sin duplicar el del solape.
- [x] **Directorio exFAT acotado**: `scan_directory` acumulaba la cadena completa
  de clústeres antes de aplicar `MAX_DIR_ENTRIES`; una cadena corrupta podía
  consumir cientos de MiB o GiB. Ahora solo retiene el espacio de las entradas
  que realmente procesa (512 KiB), avisa si recorta y ya no trunca en silencio
  clústeres mayores de 16 MiB.
- [x] **Cadena FAT32/exFAT acotada al tamaño real**: una FAT corrupta podía
  hacer que una cadena de archivo o directorio generase hasta
  `MAX_CLUSTER_CHAIN` (100.000) runs aunque el archivo fuese diminuto, y el
  barrido de directorio seguía leyendo clústeres después de alcanzar
  `MAX_DIR_ENTRIES`. Ahora solo se materializan los clústeres que cubren el
  tamaño declarado (o las entradas máximas del directorio), se deja de leer al
  llegar al tope y se conserva la detección de ciclos con una ventana corta de
  inspección. Regresión: cadena 2→3→4→5→6 con tamaño de 1 KiB devuelve solo dos
  runs, y un ciclo 2↔3 sigue generando el aviso “Ciclo infinito”.
- [x] **Clon incompleto descartado en carving**: antes bastaba con que existiera
  `imagen_sector_guard.img` para escanearlo; si el clon estaba truncado (p. ej.
  una imagen abortada), el Nivel 4 revisaba menos bytes que el dispositivo sin
  avisar. Ahora solo se usa si cubre los sectores del origen; en caso contrario
  se lee el origen en solo lectura y el progreso lo indica. Regresión: imagen de
  20 MiB con un clon de 16 MiB y un PNG en el MiB 18 debe encontrarlo usando el
  origen (`SOURCE_READ_ONLY`).
- [x] **Clon truncado reparado antes del Nivel 3**: el refinamiento profundo
  confiaba en el mapa de reanudación aunque el archivo `imagen_sector_guard.img`
  estuviera truncado. Si el mapa afirmaba cobertura completa, abría el clon
  incompleto y trabajaba sobre datos ausentes. Ahora comprueba también el tamaño
  real del archivo: si no cubre el origen, completa el clon con la pasada rápida
  antes de refinar. Regresión: mapa completo + imagen truncada a la mitad debe
  terminar con un clon idéntico al origen.
- [x] **Nombres de exportación seguros en Windows**: un archivo recuperado
  llamado `NUL`, `CON`, `COM1`, etc. pasaba el filtro y `File::create` escribía
  en el dispositivo, dejando un registro de exportación engañoso. El saneado
  ahora evita nombres de dispositivo reservados (también con extensión) y
  recorta puntos/espacios finales.
- [x] **ZIP de recuperación endurecido (Zip Slip y colisiones)**: los nombres de
  entrada del ZIP solo se saneaban con `replace("..", "_")`, así que un nombre
  manipulado podía conservar `\`, `:` o caracteres de control, y dos archivos
  con la misma ruta se sobrescribían al extraer. Ahora se sanea cada componente
  (trata `\` como separador, bloquea `..`, controles, `:*?"<>|` y dispositivos
  reservados) y se deduplican los nombres con sufijos `_2`, `_3`… Regresiones:
  rutas con `..`, separadores Windows, unidades y dispositivos no escapan del
  destino, y homónimos reciben nombres únicos.
- [x] **Carving restringido a espacio no asignado** (cierra P2 #20 para
  NTFS, FAT32 y exFAT): el Nivel 4 ahora consulta el mapa real de asignación
  antes de escanear. En NTFS lee el `$Bitmap` (registro MFT 6), decodifica sus
  data runs —incluidos los *sparse runs*, que representan clústeres libres— y
  convierte los bits en rangos de bytes absolutos. En FAT32 lee la tabla FAT por
  chunks y marca como asignada toda entrada distinta de 0 (libre) y `0x0FFFFFF7`
  (defectuosa). En exFAT localiza la entrada *Allocation Bitmap* (0x81) en el
  directorio raíz, lee su bitmap por chunks y traduce cada bit al clúster
  correspondiente (el bit 0 es el clúster 2). El carving invierte esos rangos y
  recorre **solo el espacio libre**, con el mismo ventaneo de 16 MiB, progreso
  por bytes escaneados y cancelación. Si no hay mapa fiable (BitLocker, tabla
  corrupta, error de lectura, sin particiones o más de 50.000 rangos libres),
  cae con un aviso de auditoría `CARVE_ALLOC_MAP` al escaneo completo para no
  perder datos. El mensaje final informa de los bytes libres realmente
  escaneados. Regresión: un PNG en un clúster asignado no se reconstruye y otro
  idéntico en un clúster libre sí (FAT32 y exFAT).
- [x] **Límites de escaneo ya no truncan en silencio** (2026-12-09):
  - `$MFT` NTFS: se recorre cada run por bloques alineados al tamaño de
    registro (antes se leía solo el primer bloque de 16 MiB de un run y se
    saltaba el resto) y el tope sube de 4.096 a 65.536 registros. Si el volumen
    supera el tope, se emite un aviso de truncamiento en lugar de cortar sin
    traza.
  - Data runs NTFS y del `$Bitmap`: al alcanzar `MAX_DATA_RUNS` se añade un
    aviso de que el archivo o el mapa de asignación puede quedar incompleto.
  - Tabla FAT32/exFAT: si supera los 8 MiB leídos, se avisa de que los archivos
    con clústeres fuera de ese tramo pueden no reconstruirse.
  - Escaneo crudo de `$MFT` huérfanos: si el origen supera los primeros 16 MiB,
    se avisa de que puede haber registros más allá.
  - Regresiones: aviso por exceso de data runs y por ventana de 16 MiB del
    escaneo crudo.
- [x] **Más topes con traza, no silenciosos** (2026-12-10):
  - Cadenas FAT32/exFAT de más de `MAX_CLUSTER_CHAIN` clústeres avisan de que el
    archivo puede quedar incompleto (antes solo se materializaban los primeros
    100.000 clústeres).
  - El escaneo de directorios FAT32/exFAT avisa al alcanzar `MAX_DIR_ENTRIES`.
  - Un registro `$MFT` con más de `MAX_ATTR_ITERATIONS` atributos deja aviso en
    el propio registro.
  - La exportación individual detecta recuperaciones parciales: si se escriben
    menos bytes que `size_bytes`, añade una entrada de auditoría
    `EXPORT_RECOVERED_FILE_PARTIAL`, devuelve `incomplete: true` con
    `expectedBytes` y la interfaz avisa de los bytes recuperados en lugar de
    presentar el archivo como completo.
- [x] **Archivos NTFS con huecos (sparse) reconstruidos correctamente** (2026-12-10):
  los *sparse runs* se descartaban, así que los datos posteriores al hueco se
  desplazaban y el archivo exportado quedaba corrupto. Ahora se representan como
  `DataRunExtent { isSparse: true }` y la extracción los rellena con ceros,
  conservando el tamaño y los offsets lógicos. El escaneo del `$MFT` también
  avanza la numeración de registros sobre tramos sparse en lugar de leer basura.
  Regresiones: decodificación de runs sparse y reconstrucción 1024 ceros + datos
  reales sin desplazamiento.
- [x] **$DATA NTFS comprimido con LZNT1 descomprimido de verdad** (2026-12-10):
  antes solo se avisaba del atributo comprimido. Ahora los data runs se agrupan
  en unidades de compresión de 16 clústeres, se distinguen las unidades
  almacenadas sin comprimir (16 clústeres) de las comprimidas y los huecos
  sparse, y se descomponen los sub-bloques LZNT1 de 4 KiB con tokens literales y
  frases solapadas. Si una unidad está dañada se rellena con ceros para no perder
  el resto del archivo. La marca viaja en `DataRunExtent.isCompressed`, por lo
  que se conserva en el JSON de la base de datos sin migración.
  Regresiones: literales + relleno, frase con solapamiento, sub-bloque sin
  comprimir y unidad comprimida con cola sparse extraída por streaming.
- [x] **Aviso de $DATA cifrado (EFS)**: si el atributo `$DATA` tiene la marca de
  cifrado, el archivo queda marcado con advertencia porque no se puede recuperar
  sin la clave.
- [x] **Carving HEIC/HEIF y AVIF** (2026-12-11): ambos usan el contenedor ISO
  BMFF con `ftyp`, igual que MP4. El carving ahora lee el *major brand* y la
  lista de *compatible brands* para clasificar HEIC (`heic`, `heix`, `heim`,
  `heis`, `hevc`, `hevx`, `hevm`, `hevs`, `mif1`, `msf1`) y AVIF (`avif`,
  `avis`) en lugar de etiquetarlos como MP4. Se añadieron al selector de firmas,
  a la categoría `IMAGEN`, al detector de cabeceras del visor hex y a los MIME
  `image/avif` e `image/heic`. También se soportan los boxes ISO con tamaño 0
  (hasta el final del medio) y tamaño 1 (largesize de 64 bits), frecuentes en
  `mdat` de fotos reales. El motor TypeScript de referencia incorpora la misma
  clasificación.
  Regresiones: clasificación por brands, carving de un HEIC y un AVIF en la
  misma imagen y detección de cabeceras ISO BMFF.
- [x] **Pruebas**: 132 pruebas (130 en verde y 2 ignoradas: hardware y sparse
  >4 GiB). Se añadieron regresiones para un `data run` de 16 MiB + 1 byte
  (antes se truncaba), para la escritura incremental del ZIP, para el carving
  más allá de 16 MiB y en los límites de ventana, para el recorte de cadenas
  FAT32/exFAT, para descartar clones incompletos (carving y Nivel 3), para
  nombres de dispositivo reservados, para el saneado/unicidad de entradas ZIP y
  para los mapas de asignación (FAT32, `$Bitmap` NTFS, bitmap exFAT,
  inversión/fusión de rangos, fallback a dispositivo completo y carving que omite
  clústeres asignados en FAT32 y exFAT). `cargo fmt --check`, `cargo clippy
  --all-targets -- -D warnings` y `npm run lint` limpios.
- [x] **Respaldo SMART con smartctl** (avance de P2 #14): si los IOCTL nativos
  no exponen telemetría, se usa una instalación existente de smartmontools
  (`smartctl -a -j`, límite de 15 s, JSON ATA/NVMe) sin empaquetarla ni buscarla
  en `PATH`. Si el primer intento devuelve salida sin JSON útil, se reintenta una
  vez con `-d sat` para puentes USB-SATA que solo responden a ATA passthrough.
  Cuando los datos vienen del respaldo, el triaje añade el aviso
  `SMART_SOURCE_SMARTCTL` para dejar traza de la fuente. Si no está, falla,
  expira o el JSON no es interpretable, se mantiene `SMART_UNAVAILABLE`.
  Cubierto con seis pruebas de parseo, mapeo de nombres y decisión de reintento;
  queda pendiente validarlo en hardware real (#19).
- [x] **Severidad SMART en el triaje**: la decisión de ruta ahora considera los
  atributos en estado crítico que no se reflejan en los contadores clásicos
  (`Critical_Warning` de NVMe, repuesto bajo umbral, desgaste `Percentage_Used`
  y temperatura). Advertencia crítica o temperatura elevada → Nivel 3 con
  confirmación explícita; solo desgaste → Nivel 2. Se emite el aviso
  `SMART_CRITICAL_ATTRIBUTE` y hay regresión para un NVMe con
  `critical_warning` y 0 `media_errors`.
- [x] **Formato Rust normalizado** (2026-12-09): `cargo fmt` aplicado a todo
  `src-tauri`, `cargo fmt --check` pasa y se añadió como paso del workflow CI,
  cerrando el último hueco técnico de #12 salvo la creación del repositorio.
- [x] **Parser FAT32/exFAT sin pánicos evitables** (2026-12-09): el helper de
  confianza ya no parsea JSON con `expect`; ahora mapea los literales `ALTA`,
  `MEDIA`, `BAJA` y `NULA` y cae en `NULA` ante cualquier valor inesperado.
  Regresión incluida.
- [x] **TypeScript estricto** (2026-12-09): `tsconfig.json` activa `strict`,
  `noImplicitReturns`, `noImplicitOverride`, `noUnusedLocals`,
  `noUnusedParameters`, `noFallthroughCasesInSwitch` y
  `forceConsistentCasingInFileNames`. Solo hubo que retirar un import y
  renombrar un parámetro no usado; `npm run lint`, `npm test` y
  `npm run build` pasan.
- [x] **ZIP64 en paquetes de recuperación y carving** (2026-12-09): el escritor
  ZIP activa `large_file(true)`, de modo que una entrada de más de 4 GiB ya no
  aborta el paquete con `Large file option has not been set`. Regresión que
  comprueba las cabeceras ZIP64 y que el archivo sigue siendo legible.
- [x] **Exportación individual sin sobrescrituras** (2026-12-09): la extracción
  de un archivo recuperado ya no usa `File::create` sobre un nombre existente.
  Crea con `create_new` (atómico) y, si el nombre está ocupado, usa
  `nombre (2).ext`, `nombre (3).ext`…; el resultado devuelve el nombre real en
  `safeFileName`. Regresión que comprueba sufijos, archivos ocultos y que el
  contenido anterior queda intacto.
- [x] **Release reconstruido** tras la migración i18n y el endurecimiento SMART
  (2026-12-09):
  - portable — 10.289.152 bytes — SHA-256
    `031D350DB6C0C4D69AC6A32E5C009980BDCB5CBADF89624BBB4B4824549507AD`
  - setup — 2.979.994 bytes — SHA-256
    `671892D2B6F14FAA8C1BC7D266FB55AC601B9D0E5D12B6982452C7280A2E970B`
  - Verificado que el portable embebe las cadenas del catálogo i18n (p. ej.
    «Canal activo · EnumerateDevices respondió» y «Reconstrucción por cabeceras y
    pies de archivo»), lo que confirma que el binario distribuye el frontend
    migrado.

## Hecho en la pasada del 2026-12-05

- [x] **Autenticación de la API local** (resuelve P0 #1): el servidor sigue
  ligado solo a `127.0.0.1` en un puerto efímero, pero ahora genera un token de
  256 bits al arrancar. Toda petición `/api/*` exige el token por cabecera
  `X-Zainder-Token`, `Authorization: Bearer` o `?token=` (necesario para SSE,
  descargas e imágenes, que no pueden enviar cabeceras). Se valida además el
  `Host` exacto (`127.0.0.1:<puerto>`) y, si viene, el `Origin`, para bloquear
  DNS rebinding y webs remotas. La WebView recibe el token mediante un script de
  inicialización que añade la cabecera a `fetch`; un proceso local ajeno recibe
  `401`. La comparación del token es en tiempo constante.
- [x] **Corrección del 401 intermitente en la WebView** (2026-12-11): el script
  de arranque resolvía las rutas `/api/*` contra `window.location.href`, pero se
  ejecuta antes de que el documento tenga su URL definitiva (puede ver
  `about:blank`). Si eso ocurría, `new URL('/api/...', 'about:blank')` lanzaba y
  la cabecera `X-Zainder-Token` no se añadía, produciendo «No autorizado».
  Ahora Rust inyecta el origen exacto (`http://127.0.0.1:<puerto>`) y las rutas
  relativas `/api/...` se reconocen por prefijo, sin depender de
  `window.location`. Se añade un segundo respaldo en `withToken()` y un aviso
  accionable en la UI cuando el canal seguro no se inicializa (en vez del 401
  crudo). Regresión: el test del bootstrap exige el origen literal y prohíbe
  resolver las rutas de API contra `window.location`; además, el script no
  inyecta el token si la WebView navega a un origen ajeno.
- [x] **CSP estricta y cabeceras defensivas** (resuelve P0 #4): se eliminan las
  fuentes de Google (el frontend ya no depende de la red) y el servidor envía
  `Content-Security-Policy` en todas las respuestas (`default-src 'self'`,
  `script-src 'self'`, `style-src 'self' 'unsafe-inline'`, `img-src 'self' data:
  blob:`, `connect-src 'self'`, `frame-ancestors 'none'`, etc.) junto con
  `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` y
  `X-Frame-Options: DENY`. También se fija en `tauri.conf.json`.
- [x] **Tests**: 93 pruebas (91 en verde y 2 ignoradas: una de hardware y otra
  `#[ignore]` de >4 GiB), incluida una prueba HTTP real del router que verifica
  `401` sin token, `200` con token por cabecera y por query, `403` con
  `Host`/`Origin` ajenos, carga de estáticos sin token y presencia de CSP.
  `cargo clippy --all-targets -- -D warnings` sin warnings.
- [x] **Auditoría de path traversal en estáticos y descargas**: los endpoints de
  descarga (`/api/images`, `/api/recovered`, `/api/carved`) reducen el nombre a
  su *basename* y validan la ruta con `ensure_path_inside_base`; la vista previa
  no toca rutas arbitrarias (usa la entrada de la base de datos) y los estáticos
  se resuelven contra el `include_dir!` en memoria. Se añadieron tests de
  regresión para `..`, directorios hermanos y separadores de ruta.
- [x] **Corpus dorado y test sparse > 4 GiB** (resuelve P1 #11):
  - `test_image::golden_corpus_tests` genera las 6 imágenes LAB deterministas
    (GPT/NTFS, MBR/FAT32, exFAT corrupto, BitLocker/NVMe, HDD con fallo y HDD
    degradado), calcula su SHA-256 y lo compara con una tabla fija. Si el
    generador cambia de bytes, el test falla y obliga a decidir si el cambio es
    intencionado (`SAMPLE_IMAGE_VERSION`) o un bug. También comprueba que dos
    generaciones independientes son idénticas byte a byte.
  - `imaging::robustness_tests::sparse_image_over_4gib_roundtrips_and_hashes`
    es `#[ignore]` (necesita ~4,3 GiB libres): crea un archivo sparse de
    **4 GiB + 1 MiB**, lo clona con Nivel 2, verifica que la imagen no se trunca,
    que los marcadores del primer/medio/último sector se copian y que el
    SHA-256 del clon coincide con el del origen. **Ejecutado y en verde**
    (673 s en debug). Comando:
    `cargo test sparse_image_over_4gib -- --ignored --nocapture`.
- [x] **Fuzzing determinista de los parsers binarios** (sin crates):
  - `parsers::fuzz_tests` muta el corpus LAB con un PRNG xorshift64 de semillas
    fijas (6 imágenes × 40 mutaciones), genera 96 imágenes de bytes aleatorios
    (un tercio con MBR plausible) y añade casos hostiles hechos a mano: $MFT y
    geometría NTFS extremos, clúster exFAT de 2^25 sectores con cadena FAT a un
    clúster casi EOC, GPT con tabla fuera de límites y rangos invertidos, ciclo
    EBR inmediato y diferido, y FAT32 con geometría absurda.
  - Cada caso se abre con `ReadOnlyBlockDevice` y recorre
    `parse_partitions` + `probe_filesystem_signature` + el parser del sistema de
    archivos detectado. Devolver `Err` o warnings es válido; un pánico o un
    bloqueo hace fallar el test.
  - **Encontró y se corrigieron cuatro desbordamientos de enteros reales** en
    builds debug, todos con campos corruptos: `$MFT` (`mft_lcn *
    bytes_per_cluster`), tamaño de partición GPT (`last_lba - first_lba + 1`),
    offset de clúster exFAT (`(cluster - 2) * bytes_per_cluster`) y longitud de
    ELF en carving (`shoff + shentsize * shnum`, que desborda con `shoff` cerca
    de `u64::MAX`). Ahora usan aritmética saturante y los chequeos de límites
    siguen rechazando el offset.
  - `fuzz_tests::deep_scan_does_not_panic` extiende la campaña al escaneo
    profundo (`deep.rs`): 6 imágenes × 12 mutaciones de `scan_lost_partitions_
    with_recovery` + `scan_raw_mft_orphans`, más dos imágenes con 128 registros
    `FILE` de campos pseudoaleatorios y fixup USA válido (atributos con longitud
    y offsets extremos, nombres de longitud máxima). Cubre el parser de run
    lists y atributos `$MFT` que antes no se ejercitaba.
  - `fuzz_tests::carving_does_not_panic` cubre el carving de firmas (Nivel 4):
    6 imágenes × 4 mutaciones y 9 imágenes hostiles con cabeceras extremas
    (ELF con tabla de secciones fuera de rango, ZIP con comentario máximo,
    SQLite de 64 KiB/página, PE con offsets máximos, PNG/PDF/RIFF/MP3 en los
    bordes del buffer). Cada caso escribe sus artefactos en un directorio
    temporal independiente del origen.
  - Campaña final: **433 casos** (326 base + 74 de escaneo profundo + 33 de
    carving), sin pánicos, en ~2,2 s.
- [x] **Nombres accesibles y regiones vivas** (avance de P2 #17): se etiquetaron
  los controles que dependían solo del `placeholder` (imagen de disco, filtro
  del registro, búsqueda de bytes y por ruta, reintentos y selección de carving),
  los avisos usan `role="alert"`/`role="status"`, el porcentaje de cobertura se
  anuncia con `aria-live="polite"` y las vistas previas se exponen como
  `role="region"` con nombre.
- [x] **Navegación por teclado y foco** (cierra el resto de P2 #17): enlace
  «Saltar al contenido principal», `aria-current` en la navegación y en el nivel
  activo del asistente, y paneles de vista previa (Explorer y Carving) con
  `tabIndex`, foco al abrir, `Escape` para cerrar y retorno del foco al botón de
  origen. Las tablas, filtros y botones ya eran controles nativos accesibles por
  teclado.
- [x] **Terminología honesta en imaging** (avance de P2 #18): la etiqueta
  "Recuperación total" pasó a "Cobertura de lectura", que es lo que mide
  realmente el porcentaje.
- [x] **README reescrito** (resuelve P2 #13): ya no es el boilerplate de AI
  Studio. Documenta capacidades, requisitos, compilación, verificación de
  SHA-256, ubicación de datos, modelo de seguridad y limitaciones reales
  (SmartScreen, BitLocker, SMART por USB, TRIM).
- [x] **CI y `.gitignore`** (avance de P2 #12): workflow de GitHub Actions en
  Windows con `npm ci`, `npm run lint`, `npm run build`, `cargo clippy -D
  warnings`, `cargo test`, `npx tauri build` y publicación de checksums.
  `.gitignore` excluye `node_modules`, `dist`, `target`, `release` y secretos.
  `cargo fmt --check` se deja fuera por ahora: el código heredado no está
  formateado y normalizarlo merece un commit propio. Falta inicializar el
  repositorio Git y subirlo.

## Hecho en la pasada del 2026-12-04

- [x] **Identidad del origen en el mapa de reanudación** (resuelve P1 #6):
  `DiskImageRecord` guarda `sourceFingerprint` (modelo|serie|capacidad|sector|
  interfaz). Reanudar con otro disco o con otro tamaño aborta con un error
  explícito en vez de aplicar runs ajenos o sobrescribir la imagen. Los mapas
  antiguos sin huella se aceptan por compatibilidad.
- [x] **Clasificación de errores de E/S** (resuelve P1 #8): `EngineError`
  conserva el código nativo. Un CRC (23) o un error de dispositivo (1117)
  permiten dividir/reintentar; una desconexión (1167/1617/483) **aborta** el
  imaging en lugar de rellenar el resto con ceros y aparentar una copia válida.
  También se aborta en la pasada profunda si el disco desaparece.
- [x] **Backoff acotado en Nivel 3** (avance de P1 #9): espera 20→250 ms entre
  reintentos de un mismo sector para dar tiempo al disco a recuperarse.
- [x] **Presupuesto de tiempo por sector en Nivel 3** (cierra el núcleo de
  P1 #9): cada sector tiene 30 s acumulados; si un timeout los agota no se
  reintenta más y se reportan los intentos realmente hechos en vez de
  `max_retries`. Evita que un sector muerto cuelgue la pasada durante horas.
- [x] **Preflight de espacio en el destino**: antes de crear/reanudar la imagen
  se consulta el espacio libre real (`GetDiskFreeSpaceExW`) del volumen de
  destino y se aborta con un mensaje claro si no cabe (evita fallar tras horas).
- [x] **Límite de archivo por sistema de archivos** (resuelve P1 #7): se
  detecta el FS del destino con `GetVolumeInformationW`. FAT32 (> 4 GiB−1) y
  FAT/FAT16 (> 2 GiB−1) se rechazan con un mensaje que pide NTFS/exFAT o
  dividir la imagen; exFAT/NTFS/ReFS no se bloquean.
- [x] **Test de reanudación con archivo real** (avance de P1 #11): se completa
  una imagen de 1 MiB desde un archivo, se simula un corte truncando imagen y
  mapa, se corrompe el prefijo confirmado y se verifica que al reanudar **no**
  se reescribe el prefijo y sí se copia correctamente el resto del origen.
- [x] **Estado persistente del imaging** (resuelve P1 #10): `IMAGEN_EN_PROGRESO`
  al iniciar Nivel 2/3, `CANCELADO` si no termina, y reconciliación al arranque
  de cualquier estado en progreso huérfano. La UI muestra "Imagen en progreso"
  o "Cancelado · reanudable".
- [x] **Mapa de reanudación durable**: todas las persistencia del mapa usan
  `write_map_atomic` (temporal sincronizado con `sync_all` + `MoveFileExW`
  atómico). Antes de confirmar el avance se hace `flush`/`sync_data` de la
  imagen, de modo que un corte no deja un mapa que apunte a bytes no escritos.
- [x] **Verificación de integridad completa y reanudable** (resuelve P0 #5):
  `POST /verify-integrity?full=1` hashea el clon **y** el origen completos con
  SHA-256 estándar (bloques de 4 MiB), emite progreso por SSE y compara tamaños
  y hashes de extremo a extremo. El estado interno de SHA-256 se persiste cada
  256 MiB en `data/hashes/<sesión>.sha256.json` (escritura atómica); si la app
  se cierra o se cancela, la siguiente verificación continúa desde el último
  checkpoint en vez de releer todo el disco. El checkpoint se invalida si
  cambian la huella del origen, rutas, tamaños o el mtime del clon, y un
  checkpoint ya completado no se reutiliza como caché (volver a verificar
  relee todo). Devuelve `partial:false`, `imageSha256`, `sourceSha256`,
  `sizesMatch`, `imageComplete`, `sourceComplete`, `resumed` e `intact`. La
  verificación es cancelable con `POST /cancel-verification` **sin** degradar
  la sesión a `CANCELADO`. El resultado completo se guarda en la tabla
  `integrity_verifications` y aparece en el informe forense con ambos hashes y
  el estado de completitud; la UI de imaging muestra el último resultado.
- [x] **Tests**: 77 pruebas en verde (1 de hardware ignorada). Se añadieron
  tests de clasificación de errores, desconexión del origen, rechazo de mapas
  de otro dispositivo/tamaño, presupuesto de tiempo por sector, límites de
  tamaño por sistema de archivos, reanudación con archivo real, reconciliación
  de imaging huérfano, SHA-256 reanudable (estado exportado/importado), hash de
  archivo reanudado y cancelación. `cargo clippy --all-targets` sin warnings.

## Hecho en la pasada del 2026-12-03

- [x] **SMART/NVMe real**: `health.rs` consulta `IOCTL_STORAGE_PREDICT_FAILURE`,
  el log de salud NVMe, TRIM y temperatura. Si no hay evidencia suficiente se
  devuelve `None` y el triaje muestra `SMART_UNAVAILABLE` en vez de "nominal".
- [x] **IOCTL NVMe corregido**: `STORAGE_PROTOCOL_SPECIFIC_DATA` se envía en
  `AdditionalParameters` (offset 8) con longitud canónica 52; un test unitario
  verifica el layout para que no vuelva el `ERROR_INVALID_PARAMETER (87)`.
- [x] **Parser ATA endurecido**: se valida revisión SMART y checksum de 512
  bytes, se deduplican IDs, se descartan horas > 5.000.000 y temperaturas
  fuera de rango, y la temperatura de los atributos 190/194 se toma del byte
  bajo (no de los 48 bits empaquetados). Páginas inválidas → `None`.
- [x] **Latencia E/S real en triaje**: muestras pequeñas con `TRIAGE_LATENCY_PROBE`;
  los errores cuentan como timeout y no abortan.
- [x] **Imaging robusto**: lectura por rangos con división recursiva ante error,
  relleno de ceros en sectores irrecuperables, mapa sectorial persistido cada
  256 MiB y reanudación desde el prefijo contiguo ya copiado.
- [x] **Nivel 3 real**: completa/reanuda primero la imagen rápida, usa split por
  rangos y reintenta de verdad hasta `max_retries` por sector (con lectura
  inversa opcional).
- [x] **Hash de integridad honesto**: `verify-integrity` devuelve `partial`,
  `hashedBytes` y `totalBytes`; la UI deja de afirmar "0 bytes modificados"
  cuando solo se compararon los primeros 64 MiB.
- [x] **Tests**: 59 pruebas en verde (1 de hardware ignorada), incluida la
  recuperación con fuente falsa que falla en LBAs concretos y la validación
  del layout NVMe. `cargo clippy --all-targets` sin warnings.

---

## P0 — Bloqueantes para uso profesional

### 1. API local sin autenticación (2026-12-03)
**Por qué:** el servidor HTTP local permite operaciones de recuperación a
cualquier proceso que alcance el puerto. Un token efímero generado al arrancar,
validación de `Origin`/`Host` y bind exclusivo a `127.0.0.1` eliminan la
superficie más grave.
**Estado:** **hecho (2026-12-05)**. Token de 256 bits por arranque exigido en
`/api/*` (cabecera `X-Zainder-Token`, `Authorization: Bearer` o `?token=`),
validación de `Host`/`Origin` exactos, comparación en tiempo constante y
`401`/`403` con JSON. La WebView lo recibe por script de inicialización.

### 2. Toda la aplicación se ejecuta elevada (2026-12-03)
**Por qué:** `requireAdministrator` en el manifiesto eleva también la UI y el
servidor HTTP, multiplicando el impacto de cualquier fallo. Hay que separar un
proceso auxiliar elevado con una IPC mínima y dejar la UI sin privilegios.
**Estado:** pendiente.

### 3. Instalador y binarios sin firma de código (2026-12-03)
**Por qué:** SmartScreen y Windows Defender bloquean binarios no firmados y el
usuario no puede verificar el origen. Requiere certificado OV/EV, firma de EXE y
del instalador NSIS, y publicación de hashes SHA-256.
**Estado:** pendiente.

### 4. `csp: null` en `tauri.conf.json` (2026-12-03)
**Por qué:** sin Content-Security-Policy, cualquier contenido inyectado en el
WebView tiene acceso amplio. Definir una CSP estricta compatible con el frontend
y revisar recursos remotos.
**Estado:** **hecho (2026-12-05)**. CSP estricta servida por la API en todas las
respuestas y fijada en `tauri.conf.json`; se eliminaron las fuentes remotas de
Google y se añadieron `nosniff`, `no-referrer` y `X-Frame-Options: DENY`.

### 5. Hash de integridad incompleto (2026-12-03)
**Por qué:** los primeros 64 MiB no detectan cambios en el resto del disco. Hay
que implementar hash completo en streaming con progreso y reanudación (o un
árbol de hashes por bloques) y comparar origen contra clon de extremo a extremo.
**Estado:** **hecho (2026-12-04)**. La verificación completa (`?full=1`) hashea
clon y origen enteros con **SHA-256 estándar** (compatible con `sha256sum`), en
bloques de 4 MiB y con progreso por SSE. El estado interno de SHA-256 se
persiste cada 256 MiB (`data/hashes/<sesión>.sha256.json`, escritura atómica):
si la app se cierra o el usuario cancela, la siguiente pasada reanuda desde el
checkpoint en lugar de releer un disco de varios TB. El checkpoint incluye
huella del dispositivo, rutas, tamaños y mtime del clon; si algo cambia se
descarta. Un checkpoint completo no se reutiliza como caché: volver a verificar
relee todo. La UI tiene el botón "Verificación completa (origen vs clon)" y la
verificación es cancelable sin marcar la sesión como `CANCELADO`. El resultado
completo se persiste en la tabla `integrity_verifications` (una fila por sesión,
se reemplaza) y se incluye como sección propia en el informe forense con ambos
hashes, tamaños, completitud y si se reanudó desde checkpoint. La huella de
64 MiB sigue siendo la comprobación rápida por defecto.

---

## P1 — Fiabilidad del imaging

### 6. Identidad del origen en el mapa de reanudación (2026-12-03)
**Por qué:** si el usuario conecta otro disco entre reanudaciones, los runs
antiguos se aplicarían al dispositivo equivocado. Guardar modelo, número de
serie, capacidad y tamaño de sector en el mapa y abortar si no coinciden.
**Estado:** **hecho (2026-12-04)**. `sourceFingerprint` + validación de tamaño;
los mapas antiguos sin huella se aceptan por compatibilidad.

### 7. Destinos con límite de 4 GiB (FAT32/exFAT) (2026-12-03)
**Por qué:** `set_len` y la escritura de una imagen mayor de 4 GiB fallan o se
truncan en FAT32. Detectar el sistema de archivos del destino, avisar y trocear
la imagen o exigir NTFS/exFAT/reFS.
**Estado:** **hecho (2026-12-04)**. `GetVolumeInformationW` identifica el
sistema de archivos del destino; FAT32 (> 4 GiB−1) y FAT/FAT16 (> 2 GiB−1)
abortan con un mensaje que pide NTFS/exFAT o dividir la imagen. exFAT/NTFS/ReFS
no se bloquean. Falta, si se quiere, el troceado automático.

### 8. Clasificar errores de E/S (2026-12-03)
**Por qué:** ahora todo error se trata igual. Distinguir `ERROR_CRC` (sector
físicamente malo), `ERROR_DEVICE_NOT_CONNECTED` (desconexión), timeout y error
transitorio permite decidir si reintentar, esperar o abortar con seguridad.
**Estado:** **hecho (2026-12-04)**. CRC/1117 → dividir y reintentar; timeout →
reintentar; 1167/1617/483 → abortar sin rellenar con ceros.

### 9. Backoff y tiempo máximo por sector en Nivel 3 (2026-12-03)
**Por qué:** los reintentos son inmediatos. En discos mecánicos conviene esperar
entre intentos, alternar orden y fijar un tiempo máximo por sector para no
colgar la operación indefinidamente.
**Estado:** **hecho (2026-12-05)**: backoff 20→250 ms, aborto por desconexión y
presupuesto de **30 s acumulados por sector** (si un timeout agota el
presupuesto no se reintenta más; se reportan los intentos reales). La pasada
rápida es ascendente y la pasada profunda (`reversePass`, activado por defecto)
recorre primero los runs pendientes y luego los sectores fallidos en orden
**inverso**, alternando el sentido de lectura entre pasadas.

### 10. Estado persistente de operaciones en curso (2026-12-03)
**Por qué:** si la app se cierra durante un imaging, el mapa puede quedar con
hash vacío y la DB no refleja el estado. Añadir `IN_PROGRESS`/`CANCELLED`,
reconciliar al arranque y mostrar el progreso recuperable en la UI.
**Estado:** **hecho (2026-12-04)**. Nuevo estado `IMAGEN_EN_PROGRESO`; los
handlers de Nivel 2/3 lo fijan al empezar y pasan a `CANCELADO` si la operación
no termina. Al arrancar, `reconcile_stale_imaging` marca como `CANCELADO`
cualquier imaging que quedó en progreso. La UI muestra "Imagen en progreso" o
"Cancelado · reanudable" (cuando hay mapa) en la cabecera de sesión.

### 11. Pruebas de imaging con archivos reales (2026-12-03)
**Por qué:** los tests actuales usan una fuente falsa. Añadir un test de
integración con una imagen de archivo real (incluido un archivo sparse > 4 GiB) y
corrupción simulada, verificando reanudación y hash final.
**Estado:** **hecho (2026-12-05)**. Hay un test de integración con archivo real
que completa la imagen y reanuda desde un mapa truncado, comprobando que el
prefijo confirmado no se reescribe y que el resto coincide con el origen. Se
añadió un test `#[ignore]` que clona un archivo **sparse de 4 GiB + 1 MiB** y
verifica que no se trunca, que copia los sectores del final y que el SHA-256 del
clon coincide con el origen (ejecutado en verde). La corrupción física real de
sectores se cubre con las zonas simuladas del Nivel 3; su validación en hardware
sigue dependiendo de #19.

---

## P2 — Producto y mantenimiento

### 12. Repositorio Git y CI (2026-12-03)
**Por qué:** no hay control de versiones ni pipeline. Crear repo y CI con
`cargo fmt --check`, `cargo clippy --all-targets -D warnings`, `cargo test`,
build del frontend, `tauri build` y publicación de checksums.
**Estado:** **preparado (2026-12-16)**. `ci.yml` cubre Windows con `npm ci`,
tipos, pruebas del frontend, build, `cargo fmt --check`, clippy `-D warnings`,
pruebas del motor, `tauri build` y checksums; `release.yml` publica portable,
setup y `SHA256SUMS.txt` con tags `v*` o de forma manual. `.gitignore` y
`.gitattributes` excluyen artefactos, `data/`, `release/` y secretos, y normalizan
finales de línea. Falta únicamente crear el repositorio, hacer el primer commit y
publicarlo, lo que no se hace sin autorización explícita.

### 13. README y documentación heredados de AI Studio (2026-12-03)
**Por qué:** la documentación actual promete más de lo que el motor hace. Hay que
reescribirla con requisitos, límites reales (TRIM, SMART por USB, hash parcial),
flujo forense y guía de verificación de hashes.
**Estado:** **hecho (2026-12-05, ampliado 2026-12-16)**. `README.md` describe la
aplicación real, estructura del proyecto, requisitos, compilación con los scripts
nuevos, pruebas, verificación SHA-256, distribución por GitHub Releases, ubicación
de datos, modelo de seguridad, limitaciones explícitas, licencia GPL-3.0 y
créditos. Se aclara que `server/` y `server.ts` son la referencia del port y no el
runtime distribuido.

### 14. SMART en más hardware y puentes USB (2026-12-03)
**Por qué:** muchos puentes USB-SATA no reenvían SMART. Validar en al menos tres
controladoras y documentar el caso "desconocido"; opcionalmente detectar
`smartctl` instalado por el usuario (sin empaquetarlo) como fuente adicional.
**Estado:** **respaldo implementado (2026-12-09)**, pendiente de validación en
hardware. Si los IOCTL nativos (ATA SMART / NVMe Health Log) no devuelven nada,
la app busca una instalación existente de smartmontools en
`%ProgramFiles%\smartmontools\bin\smartctl.exe` o `%ProgramFiles(x86)%` (nunca en
`PATH`, para evitar secuestro de binarios), ejecuta `smartctl -a -j` con límite
de 15 s y traduce el JSON al mismo contrato (`smart_status`, atributos ATA y
`nvme_smart_health_information_log`). Si la primera ejecución devuelve salida sin
telemetría útil, reintenta una vez con `-d sat` (ATA passthrough) para puentes
USB-SATA; cuando el dato proviene del respaldo, el triaje emite el aviso
`SMART_SOURCE_SMARTCTL`. Si no está instalado, falla, expira o el JSON no es
interpretable, se mantiene **salud desconocida**. Siguen pendientes las pruebas
en al menos tres controladoras reales (ver #19).

### 15. Detección real de BitLocker/TRIM (2026-12-03)
**Por qué:** parte del triaje es heurístico. Consultar el estado real de
BitLocker y las capacidades de TRIM del volumen para no dar recomendaciones
genéricas.
**Estado:** **hecho (2026-12-05)**. BitLocker se detecta por la firma de volumen
`-FVE-FS-` leída del VBR de cada partición (MBR y GPT), que es el indicador
fiable de presencia. TRIM se consulta con
`IOCTL_STORAGE_QUERY_PROPERTY`/`STORAGE_DEVICE_TRIM_PROPERTY`; si el controlador
no responde, solo entonces se usa la interfaz (NVMe/SSD SATA) como indicio y el
aviso se redacta como "probable". No se consulta el estado de desbloqueo de
BitLocker porque requiere la clave del usuario.

### 16. Firma y verificación de actualizaciones (2026-12-03)
**Por qué:** sin un canal de actualización firmado, distribuir parches es
inseguro. Implementar actualización con firma y verificación de hash.
**Estado:** pendiente.

### 17. Accesibilidad e internacionalización (2026-12-03)
**Por qué:** la UI usa solo español y varios controles no tienen etiquetas
accesibles. Añadir `aria-*`, navegación por teclado y extracción de textos.
**Estado:** **resuelto (2026-12-08)**. Todos los campos de
formulario y selectores tienen nombre accesible (`aria-label` o `<label>`
asociado). Los avisos usan `role="alert"`/`role="status"`, el avance de cobertura
usa `aria-live="polite"` y las vistas previas son regiones con nombre. Se añadió
enlace de salto al contenido, `aria-current` en navegación y niveles, y los
paneles de vista previa reciben foco al abrirse, se cierran con `Escape` y
devuelven el foco al botón que los abrió. **Internacionalización:** se creó
`src/i18n.ts` con un catálogo tipado (`MessageKey`), interpolación `{param}` y
`t()`. La migración cubre el shell (`App.tsx`), `TriageView`, `ImagingView`,
`CarvingView`, `ExplorerView`, `LabReferralView` y `ArchitectureView`, además de
las etiquetas de ruta de `types.ts`; una clave inexistente falla en `tsc`. Los
mensajes que emite el motor Rust se tratan como datos y permanecen en español.
**Triaje N0 localizado (2026-12-14):** el informe incorpora un
`recommendationCode` estable (`LOGICAL_OK`, `LAB_STOP`, `DEEP_IMAGE_*`,
`FAST_IMAGE*`) y `src/triageText.ts` traduce en la pantalla los avisos por su
`code` y la recomendación por ese código, reconstruyendo los números y nombres
SMART reales (reasignados, pendientes, latencia, timeouts, atributos críticos).
Si falta el código —sesión guardada por una versión anterior— o el aviso no se
reconoce, se muestra el texto original del motor para no perder información. El
informe descargable, la telemetría y la auditoría siguen en español como datos
del motor. `tests/triageText.test.ts` fija ambos caminos en español e inglés.

### 18. Mensajes de marketing y promesas del producto (2026-12-03)
**Por qué:** expresiones como "los mejores de GitHub" o "recuperación garantizada"
no deben aparecer en la app. Sustituirlas por resultados medibles y limitaciones
explícitas.
**Estado:** **resuelto (2026-12-05)**. Se retiró "Recuperación total" de la vista
de imaging (ahora "Cobertura de lectura") y el README no promete resultados
imposibles. La pasada final no encuentra promesas en `src/` ni en el árbol de
referencia `server/`: las menciones a "forense", "laboratorio" y "profesional"
describen el dominio, y el único "100 %" es una descripción técnica de clústeres
sobrescritos. Las limitaciones (TRIM, SmartScreen, BitLocker, SMART por USB)
están explícitas.

### 19. Validar SMART ATA/NVMe en más controladoras reales (2026-12-03)
**Por qué:** la corrección del IOCTL NVMe (offset 8) y la validación por
checksum del parser ATA están cubiertas por tests de layout, pero no se pudieron
re-ejecutar contra hardware en esta pasada porque el entorno no permite aceptar
el UAC del proceso elevado. Hay que confirmar en al menos tres equipos que:
(a) el Health Log NVMe devuelve temperatura, horas, `Percentage_Used` y
`Media_Errors` reales; (b) el parser ATA no rechaza páginas legítimas por un
checksum que algún driver no copie; (c) un NVMe nunca cae en el fallback ATA y
presenta datos inventados.
**Estado:** pendiente de verificación en hardware real.

### 20. Carving restringido a espacio no asignado (2026-12-06)
**Por qué:** el Nivel 4 ya recorre todo el origen por firmas, pero no consulta el
mapa de asignación ($Bitmap de NTFS o FAT) para limitarse al espacio libre. Por
eso puede reconstruir artefactos que aún pertenecen a archivos activos. Habría
que integrar el mapa de clústeres asignados y saltar esas regiones (o marcar su
procedencia) sin perder la búsqueda en espacio no asignado.
**Estado:** **hecho (2026-12-07) para NTFS, FAT32 y exFAT**.
`parsers/allocation.rs` construye el mapa de espacio libre combinando el
`$Bitmap` de NTFS (`ntfs_allocated_ranges`, con soporte de *sparse runs*), la
tabla FAT32 (`fat_allocated_ranges`, lectura por chunks) y el bitmap de
asignación exFAT (`exfat_allocated_ranges`, entrada 0x81 del directorio raíz).
El carving invierte esos rangos y escanea solo el espacio no asignado; si no hay
mapa fiable (BitLocker, tabla corrupta, error de lectura, sin particiones o
exceso de fragmentación) vuelve al escaneo completo con un aviso de auditoría
`CARVE_ALLOC_MAP`.

### 21. Huella base diferida al iniciar la operación (2026-12-15)
**Por qué:** el modelo híbrido separa el triaje como asesor rápido del trabajo
sobre el medio. Hoy el triaje sigue calculando la huella base SHA-256 (hasta
64 MiB) cuando la ruta es segura; moverla al inicio de la imagen/análisis o a una
acción explícita reduciría la lectura durante el diagnóstico. No se hizo en esta
pasada porque toca la semántica de auditoría, la cadena de custodia del informe y
los dos motores (Rust y referencia TS), y porque la parte crítica ya está
resuelta: en síntomas mecánicos o derivación a laboratorio la huella se omite.
**Estado:** evaluado, pendiente de una pasada dedicada.

---

## Notas de entorno (no son pendientes del producto)

- **Limpieza (2026-12-11):** se eliminó
  `src-tauri/target/locked-portable-old.exe` (9,9 MB, copia de una instancia
  antigua), los temporales de compilación `target/flycheck0` y `target/tmp`, el
  `bun.lock` heredado del scaffold (el proyecto usa npm y `package-lock.json`) y
  `metadata.json` del scaffold de AI Studio (nombre antiguo «SectorGuard»), la
  carpeta `windows-native/` (prototipo WPF/Rust superado por Tauri) y la caché
  de compilación `src-tauri/target/` (~6,3 GiB). Los entregables de `release/`
  se conservan intactos; el próximo build reconstruirá `target/` desde cero.
  La eliminación del ejecutable antiguo funcionó, así que ya no está bloqueado
  por ningún proceso. Si la instancia elevada antigua (PID 33284) siguiera viva,
  conviene cerrarla manualmente con una consola de Administrador.
- `release/` contiene solo el portable y el setup. Artefactos de esta pasada
  (2026-12-16, sin la escalera lateral: navegación de etapas dentro de cada vista
  y barra compacta de progreso/cancelar, junto con el panel híbrido de métodos,
  presets por intención y bloqueos duros, el aviso `SMART_SOURCE_SMARTCTL`
  localizado, los atributos ATA
  de interfaz/mecánica, el aviso `INTERFACE_ERRORS`, el `Critical_Warning` NVMe
  decodificado, el refinamiento SATA SSD/HDD por seek penalty y, de la pasada
  anterior, el canal seguro reparado, el selector de discos, la interfaz
  bilingüe, la persistencia de preferencias, el triaje N0 localizado, la consulta
  SMART real en hardware, la huella base omitida al derivar a laboratorio, el
  tamaño de sector real y el aviso de volumen montado):
  - `ZainderRecoveryPro_1.0.0_x64_portable.exe` — 10.515.968 bytes —
    SHA-256 `BD99965F72523EA68112041E7456AB9C12BC96E29C028A3BB3AD21736C069D08`
  - `ZainderRecoveryPro_1.0.0_x64_setup.exe` — 3.047.600 bytes —
    SHA-256 `70A34511AB5B984698A082586C475C1C1DEAF62F1CBDEA4C39D7BAC0B08559E8`
