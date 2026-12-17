# Security policy

## Versiones soportadas

La rama `main` y la última versión publicada reciben correcciones de seguridad.
Las versiones anteriores no se mantienen.

## Cómo reportar una vulnerabilidad

No abras un issue público con detalles explotables. Usa
**Security → Advisories → Report a vulnerability** en el repositorio de GitHub
para enviar un aviso privado. Incluye:

- versión y arquitectura (por ejemplo, 1.0.0 x64);
- pasos de reproducción y resultado esperado;
- impacto (lectura de datos, elevación, escritura en el origen, etc.);
- si es posible, una prueba de concepto mínima.

Acuse de recibo en un plazo razonable y coordinación de la divulgación antes de
publicar detalles.

## Invariantes de seguridad del producto

Estos fallos se tratan como críticos:

- cualquier escritura en el dispositivo origen (la única apertura permitida es
  `O_RDONLY`);
- saltarse el bloqueo duro del triaje (síntomas mecánicos o derivación a
  laboratorio) desde la interfaz o la API;
- exponer la API interna fuera de `127.0.0.1` o aceptar peticiones sin el token
  de sesión;
- incluir datos del usuario (imágenes, rutas, hashes) en un informe público sin
  consentimiento.

## Alcance

El proyecto se distribuye sin firma de código. Windows SmartScreen puede
advertir; verifica siempre el SHA-256 publicado en la release. La aplicación no
sustituye a un laboratorio de recuperación física y no descifra BitLocker.
