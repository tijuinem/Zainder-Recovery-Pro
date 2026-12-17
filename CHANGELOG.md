# Changelog

Todas las versiones relevantes de Zainder Recovery Pro. El formato sigue
[Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y el proyecto usa
versionado semántico.

## [1.0.0] — 2026-12-16

Primera versión publicable.

### Añadido

- Donaciones funcionales con PayPal (importes sugeridos y cantidad libre) y
  colaboración por email en `zainder@zainder.com`, con ventana de pago
  integrada y reutilizable dentro de la aplicación.
- Enlaces externos y `mailto:` abiertos en el navegador o cliente de correo del
  sistema desde la aplicación de escritorio.
- Capturas de pantalla en `publicar/` y README único bilingüe español/inglés
  con menú de idiomas al principio.
- Triaje Nivel 0 con SMART ATA/NVMe, salud desconocida cuando no hay evidencia,
  detección de BitLocker, TRIM, volumen montado y avisos de interfaz ATA.
- Panel de métodos con recomendación del triaje, presets por intención y modo
  experto; los bloqueos duros de seguridad no se pueden saltar.
- Análisis lógico Nivel 1 para NTFS, FAT32 y exFAT en solo lectura, con
  recuperación de archivos activos y borrados, vista previa y exportación.
- Imaging sectorial Niveles 2/3 con reanudación, reintentos, lectura inversa y
  verificación SHA-256 origen/clon.
- Carving Nivel 4 sobre espacio no asignado con 17 firmas y paquete ZIP con
  manifiesto.
- Derivación a laboratorio Nivel 5 con cadena de custodia.
- Interfaz bilingüe español/inglés, accesibilidad (tema, tamaño, dislexia, alto
  contraste) y preferencias persistentes.
- Navegación de etapas dentro de cada vista, sin escalera lateral y sin pantallas
  sin salida.

### Seguridad

- Apertura del origen siempre en `O_RDONLY`.
- API interna solo en `127.0.0.1`, token de sesión de 256 bits, validación de
  `Host`/`Origin` y CSP estricta.
- Bloqueo duro de N1–N4 con síntomas mecánicos o derivación a laboratorio.
- Enlaces externos limitados a `http`, `https` y `mailto`; solo los dominios
  oficiales de PayPal se cargan en la ventana de pago integrada.

### Limitaciones conocidas

- Sin firma de código: verifica el SHA-256 publicado antes de ejecutar.
- BitLocker se detecta, no se descifra.
- SMART puede no estar disponible en algunos puentes USB.
- En SSD/NVMe con TRIM la recuperación de archivos borrados no está garantizada.
