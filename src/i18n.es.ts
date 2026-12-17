//! Catálogo de textos de la interfaz en español.
//!
//! Las claves están tipadas desde este objeto (`MessageKey`), de modo que una
//! traducción incompleta en otro idioma falla en `tsc` en vez de mostrar un
//! texto en blanco en tiempo de ejecución.

export const es = {
  'app.title': 'Zainder Recovery Pro',
  'app.documentTitle':
    'Zainder Recovery Pro — Recuperación Forense y Diagnóstico de Solo Lectura',
  'app.skipToContent': 'Saltar al contenido principal',
  'app.uploadAria': 'Seleccionar imagen de disco (.img, .dd, .raw, .vhd)',
  'app.uploadingShort': 'Cargando...',
  'app.uploadImage': 'Cargar imagen .img',
  'app.closeError': 'Cerrar error',
  'app.closeNotice': 'Cerrar aviso',

  'menu.language': 'Idioma',
  'menu.languageAria': 'Idioma de la interfaz: {language}',
  'menu.languageMenuAria': 'Seleccionar idioma de la interfaz',
  'menu.languageNameEs': 'Español',
  'menu.languageNameEn': 'English',
  'menu.options': 'Opciones y accesibilidad',
  'menu.credits': 'Créditos',
  'menu.accessibility': 'Accesibilidad',
  'menu.donations': 'Donaciones',
  'menu.back': 'Volver al menú',
  'menu.close': 'Cerrar menú',
  'menu.creditsTitle': 'Créditos',
  'menu.creditsLicense': 'Licencia',
  'menu.creditsLicenseValue': 'GPL 3.0',
  'menu.creditsDevelopedBy': 'Desarrollado por',
  'menu.accessibilityTitle': 'Accesibilidad',
  'menu.theme': 'Tema',
  'menu.themeLight': 'Claro',
  'menu.themeDark': 'Oscuro',
  'menu.fontSize': 'Tamaño de letra',
  'menu.fontNormal': 'Normal',
  'menu.fontLarge': 'Grande',
  'menu.fontXLarge': 'Muy grande',
  'menu.typography': 'Tipografía',
  'menu.typographyStandard': 'Estándar',
  'menu.typographyDyslexia': 'Dislexia',
  'menu.contrast': 'Contraste',
  'menu.contrastStandard': 'Normal',
  'menu.contrastHigh': 'Alta intensidad',
  'menu.contrastHighHint': 'Refuerza bordes y texto según WCAG 2.1 AA.',
  'menu.resetAccessibility': 'Restablecer accesibilidad',
  'menu.donationsTitle': 'Donaciones',
  'donate.subtitle': 'Tu ayuda mantiene Zainder Recovery Pro gratuito y sin anuncios',
  'donate.intro':
    'Zainder Recovery Pro es una herramienta independiente, gratuita y sin publicidad. No hay suscripciones ni funciones de pago: todo el motor está disponible para cualquiera.',
  'donate.whyTitle': '¿Por qué donar?',
  'donate.whyText':
    'Las donaciones ayudan a cubrir el mantenimiento, las pruebas de accesibilidad y el desarrollo de nuevas funciones de recuperación. Cualquier cantidad, por pequeña que sea, suma.',
  'donate.amountTitle': 'Elige el importe de tu donación',
  'donate.amountText':
    'Selecciona una cantidad o elige «Otra cantidad» para escribir tú mismo el importe en PayPal.',
  'donate.amountFree': 'Otra cantidad',
  'donate.emailTitle': 'Donar o colaborar por email',
  'donate.emailText':
    'Si prefieres acordar una donación o colaborar en el proyecto directamente, escríbenos a {email}.',
  'donate.emailAction': 'Escribir a {email}',
  'donate.donateButton': 'Donar con PayPal',
  'donate.secureTitle': 'Pago seguro con PayPal',
  'donate.secureText':
    'Al pulsar «Donar con PayPal» se abrirá una ventana segura de PayPal dentro de la aplicación para completar la donación. No necesitas registrarte en Zainder Recovery Pro ni facilitar datos personales: la aplicación no guarda nada de esa operación.',
  'donate.privacyNote':
    'Pago procesado por PayPal · Sin registro · Sin datos personales guardados',

  'nav.ariaLabel': 'Navegación principal',
  'nav.wizard': 'Asistente',
  'nav.sessions': 'Sesiones',
  'nav.audit': 'Registro',
  'nav.architecture': 'Arquitectura',

  'stageNav.label': 'Etapas de recuperación',
  'stageNav.blocked': 'Bloqueado por seguridad: usa la derivación a laboratorio',
  'stageNav.blockedNote':
    'N1–N4 bloqueados por seguridad: solo la derivación a laboratorio sigue disponible.',
  'stageNav.n0': 'Triaje',
  'stageNav.n1': 'Lógico',
  'stageNav.n2': 'Imagen',
  'stageNav.n4': 'Carving',
  'stageNav.n5': 'Laboratorio',
  'stageNav.levels23': 'N2–N3',

  'rail.level': 'Nivel {level}',
  'rail.statusRecommended': 'Recomendado',
  'rail.verifyFull': 'Verificación completa',
  'rail.engineRunning': 'Motor en curso',
  'rail.verifyMessage': 'Comparando clon y origen completos...',
  'rail.readingMessage': 'Leyendo estructuras en proceso aislado...',
  'rail.stopVerification': 'Detener verificación',
  'rail.cancelOperation': 'Cancelar operación',
  'rail.readOnlyPolicy': 'Política de solo lectura',
  'rail.readOnlyPrefix': 'Apertura ',
  'rail.readOnlyMiddle': '. Sin escrituras en origen ni ',

  'level.0.title': 'Triaje y estabilidad',
  'level.0.subtitle': 'SMART, BitLocker, TRIM',
  'level.1.title': 'Análisis lógico',
  'level.1.subtitle': 'Solo lectura MBR/GPT/FS · Recuperador básico de archivos',
  'level.2.title': 'Imagen rápida (Opcional)',
  'level.2.subtitle': 'Clonado + mapa sectorial',
  'level.3.title': 'Imagen profunda (Opcional)',
  'level.3.subtitle': 'Split, inversa y reintentos',
  'level.4.title': 'Recuperación / Carving',
  'level.4.subtitle': 'Firmas en espacio libre',
  'level.5.title': 'Derivación laboratorio',
  'level.5.subtitle': 'Parada y custodia física',

  'select.title': 'Zainder Recovery Pro · Centro de análisis en solo lectura',
  'select.subtitlePrefix': 'Selecciona un disco para analizarlo en modo estricto ',
  'select.subtitleMiddle': ' o carga una imagen de disco ',
  'select.subtitleSuffix':
    '. El clonado sectorial (Niveles 2/3) es opcional durante todo el proceso.',
  'select.checkingSystem': 'Consultando sistema...',
  'select.viewSystem': 'Ver unidades del sistema',
  'select.loadingImage': 'Cargando imagen...',
  'select.loadSamples': 'Cargar muestras de prueba (.img)',
  'select.readyTitle': 'Listo para comenzar',
  'select.readyBodyPrefix':
    'Los discos se consultan automáticamente al iniciar. Pulsa ',
  'select.readyBodyStrong': '«Ver unidades del sistema»',
  'select.readyBodySuffix':
    ' para volver a enumerar los volúmenes y bloques físicos disponibles, o selecciona directamente un archivo de imagen desde tu equipo.',
  'select.samplesHeading': 'Unidades accesibles y muestras de prueba',
  'select.systemHeading': 'Discos detectados',
  'select.disksHeading': 'Discos detectados',
  'select.disksSubtitle':
    'Haz clic en un disco para ver sus particiones y las opciones para empezar a trabajar.',
  'select.groupOs': 'Disco del sistema operativo',
  'select.groupData': 'Discos de datos',
  'select.groupExternal': 'Discos externos',
  'select.groupImages': 'Imágenes y muestras',
  'select.showHidden': 'Mostrar objetos ocultos',
  'select.showHiddenHelp':
    'Incluye particiones del sistema sin letra de unidad (EFI, MSR, recuperación).',
  'select.partitions': 'Particiones',
  'select.hiddenPartition': 'Partición del sistema',
  'select.noPartitions': 'Sin particiones detectadas.',
  'select.expandOptions': 'Ver opciones',
  'select.collapseOptions': 'Ocultar opciones',
  'select.readOnlyHint': 'Se abrirá en modo O_RDONLY.',
  'select.originsReady': '{count} origen(es) listo(s) para triaje Nivel 0',
  'select.refresh': 'Actualizar',
  'select.enumerating': 'Enumerando dispositivos...',
  'select.nonePrefix':
    'No se expusieron dispositivos de bloque crudo con permiso directo ',
  'select.noneMiddle':
    ' en esta sesión. Revisa los volúmenes montados debajo o carga una imagen binaria ',
  'select.noneSuffix': '.',
  'select.sectors': '{count} sectores ({size}B)',
  'select.serial': 'S/N {serial}',
  'select.deleteImage': 'Eliminar imagen',
  'select.triageRunning': 'Evaluando Nivel 0...',
  'select.runTriage': 'Ejecutar triaje Nivel 0',
  'select.volumesHeading':
    'Volúmenes y puntos de montaje detectados en el sistema',
  'select.volumesSubtitle':
    'Diagnóstico real de almacenamiento del host (discos físicos y volúmenes montados)',

  'table.mountPoint': 'Punto de montaje',
  'table.originSystem': 'Origen / Sistema',
  'table.capacity': 'Capacidad',
  'table.free': 'Libre',
  'table.sectorAccess': 'Acceso sectorial',

  'session.label': 'Sesión {id}',
  'session.inProgress': 'Imagen en progreso',
  'session.cancelledResumable': 'Cancelado · reanudable',
  'session.verifySource': 'Verificar SHA-256 origen',
  'session.verifyingClone': 'Verificando clon…',
  'session.verifyFull': 'Verificación completa (origen vs clon)',
  'session.report': 'Informe forense (.txt)',
  'session.viewLevel0': 'Ver Nivel 0',
  'session.changeDevice': 'Cambiar dispositivo',

  'sessions.heading': 'Historial de sesiones persistidas en SQLite',
  'sessions.count': '{count} sesiones',
  'sessions.empty':
    'Aún no hay sesiones registradas. Ejecuta un triaje Nivel 0 desde el Asistente para crear la primera sesión.',

  'table.session': 'Sesión',
  'table.device': 'Dispositivo',
  'table.recommendedRoute': 'Ruta recomendada',
  'table.level': 'Nivel',
  'table.filesCarving': 'Archivos / Carving',
  'table.imageN2N3': 'Imagen N2/N3',
  'table.date': 'Fecha',
  'table.action': 'Acción',
  'sessions.open': 'Abrir sesión',
  'sessions.delete': 'Eliminar',

  'audit.heading': 'Registro forense de operaciones sobre el dispositivo',
  'audit.activeSession': 'Sesión activa: {id} · {name}',
  'audit.selectSession':
    'Selecciona o abre una sesión para revisar cada lectura LBA auditada en SQLite.',
  'audit.filterAll': 'Todos',
  'audit.filterAlerts': 'Alertas / Bloqueos',
  'audit.filterAria': 'Filtrar operaciones del registro forense',
  'audit.filterPlaceholder': 'Filtrar operación...',
  'audit.events': '{count} eventos',
  'audit.export': 'Exportar informe (.txt)',
  'audit.empty': 'No hay eventos de auditoría cargados para mostrar.',
  'audit.inspectLba': 'Inspeccionar este LBA en Hex',

  'table.utc': 'Hora UTC',
  'table.operation': 'Operación',
  'table.lba': 'LBA',
  'table.bytes': 'Bytes',
  'table.status': 'Estado',
  'table.detail': 'Detalle',

  'notice.riskAck':
    'Marca la confirmación de riesgo en Nivel 0 antes de iniciar Nivel 1 directo, o prioriza Nivel 2/3.',
  'notice.deepScanDone':
    'Escaneo profundo completado: particiones perdidas y registros $MFT huérfanos incorporados al árbol.',

  'msg.noData':
    'El servicio local no devolvió datos (HTTP {status}). Reintenta en unos segundos o reinicia la aplicación.',
  'msg.invalidResponse':
    'El servicio local devolvió una respuesta no válida (HTTP {status}).',
  'msg.devicesError': 'Error enumerando unidades.',
  'msg.engineUnreachable':
    'No se pudo conectar con el servicio de motor local.',
  'msg.authBootstrap':
    'No se pudo inicializar el canal seguro con el motor local (falta el token de sesión). Reinicia Zainder Recovery Pro desde su propia ventana; no abras la dirección 127.0.0.1 en un navegador.',
  'msg.uploadFailed': 'Error subiendo imagen.',
  'msg.uploadFailedImg': 'Error subiendo archivo .img.',
  'msg.uploadOk':
    'Imagen "{name}" cargada y verificada en modo estricto de solo lectura.',
  'msg.imageDeleteFailed': 'No se pudo eliminar la imagen.',
  'msg.imageDeleteOk':
    'Imagen "{name}" eliminada de almacenamiento temporal.',
  'msg.imageDeleteError': 'Error eliminando imagen.',
  'msg.triageFailed': 'Error ejecutando triaje Nivel 0.',
  'msg.triageError': 'Error ejecutando triaje.',
  'msg.analyzeFailed': 'Error en análisis lógico Nivel 1.',
  'msg.analyzeWarnings': 'Advertencias diagnósticas registradas: {warning}',
  'msg.analyzeError': 'Error ejecutando análisis lógico.',
  'msg.cancelled': 'Operación cancelada de forma segura por el usuario.',
  'msg.sessionLoadFailed': 'No se pudo cargar la sesión.',
  'msg.sessionOpenError': 'Error abriendo sesión.',
  'msg.fastImageFailed': 'Error ejecutando imagen rápida Nivel 2.',
  'msg.fastImageOk':
    'Nivel 2 completado: {recovered}/{total} sectores copiados en clon aislado.',
  'msg.fastImageError': 'Error en imagen Nivel 2.',
  'msg.deepImageFailed': 'Error ejecutando pasada profunda Nivel 3.',
  'msg.deepImageOk':
    'Nivel 3 completado: {recovered} sectores recuperados · {bad} sectores físicos dañados aislados.',
  'msg.deepImageError': 'Error en imagen Nivel 3.',
  'msg.carvingFailed': 'Error ejecutando carving Nivel 4.',
  'msg.carvingOk': 'Nivel 4 completado: {count} artefacto(s) reconstruido(s).',
  'msg.carvingError': 'Error en carving Nivel 4.',
  'msg.labFailed': 'Error registrando derivación Nivel 5.',
  'msg.labOk':
    'Derivación Nivel 5 registrada en SQLite (Ticket {ticket}).',
  'msg.labError': 'Error registrando derivación Nivel 5.',
  'msg.recoverFailed': 'No se pudo exportar el archivo.',
  'msg.recoverOk':
    'Archivo extraído a unidad destino aislada con verificación SHA-256.',
  'msg.recoverPartial':
    'Archivo extraído parcialmente: {written} de {expected} bytes recuperados. Revisa el registro de auditoría.',
  'msg.bundleFailed': 'No se pudo generar el paquete ZIP.',
  'msg.bundleOk':
    'Paquete ZIP con {count} archivo(s) y manifiesto SHA-256 exportado.',
  'msg.previewFailed': 'No se pudo leer la vista previa del archivo.',
  'msg.sectorFailed': 'Error leyendo sector.',
  'msg.sessionDeleteFailed': 'No se pudo eliminar la sesión.',
  'msg.sessionDeleteOk': 'Sesión {id} eliminada de SQLite.',
  'msg.verifyFailed': 'Error verificando hash SHA-256 de origen.',
  'msg.verifyCancelled': 'Verificación completa cancelada por el usuario.',
  'msg.cloneMissing':
    'El clon ya no está en disco; no se pudo comparar con el origen.',
  'msg.intactFull':
    'Integridad completa verificada: origen y clon son idénticos ({size}, SHA-256 {hash}...).',
  'msg.intactFullResumed':
    ' Reanudado desde un checkpoint previo; se asume que el origen no cambió.',
  'msg.cloneMismatch':
    'Advertencia: el clon NO coincide con el origen (origen {source}..., clon {image}...).',
  'msg.partialIntact':
    'Huella parcial verificada: primeros {hashed} de {total} sin cambios. El resto del origen NO se comparó (SHA-256 {hash}...).',
  'msg.intactFullHash':
    'Integridad verificada: 0 bytes modificados en origen (SHA-256 {hash}...).',
  'msg.partialMismatch':
    'Advertencia: la huella parcial (primeros 64 MiB) difiere de la inicial; el origen cambió en esa zona.',
  'msg.hashMismatch':
    'Advertencia: el hash SHA-256 actual del origen difiere de la huella inicial.',

  'arch.errorLoad': 'No se pudo cargar la especificación del contrato.',
  'arch.channelActive':
    'Canal activo · EnumerateDevices respondió {devices} dispositivo(s) y {volumes} volumen(es) en {ms} ms (v{version})',
  'arch.channelError': 'Error consultando el proceso motor.',
  'arch.loading':
    'Cargando especificación del contrato IPC y decisiones arquitectónicas...',
  'arch.ipcLabel': 'Contrato IPC UI ↔ Motor aislado',
  'arch.specTitle': 'Especificación JSON-RPC v{version}',
  'arch.testChannel': 'Probar canal IPC en vivo',
  'arch.operations': 'Operaciones del contrato',
  'arch.errorCodes': 'Códigos de error tipados',
  'arch.sqliteTitle': 'Esquema de persistencia SQLite',
  'arch.sqliteSubtitlePrefix': 'Consultas preparadas parametrizadas en ',
  'arch.sqliteSubtitleSuffix': ' (modo WAL)',
  'arch.decisions': 'Registro de Decisiones Arquitectónicas (DECISIONS.md)',

  'lab.defaultTarget': 'Laboratorio Clean-Room ISO-5 (Cabina flujo laminar)',
  'lab.defaultReasonMechanical':
    'Parada obligatoria por síntomas mecánicos críticos y errores ECC no corregibles',
  'lab.defaultReasonPreventive':
    'Derivación preventiva para diagnóstico físico profesional',
  'lab.bannerKicker':
    'Nivel 5 · Protocolo de parada física y derivación a laboratorio',
  'lab.bannerTitle': 'Cese inmediato de lecturas por software y cadena de custodia',
  'lab.bannerBodyPrefix':
    'Cuando una unidad presenta ruidos de cabezal, bloqueos mecánicos o un volumen elevado de sectores no corregibles (',
  'lab.bannerBodyMiddle': ' UNC / ',
  'lab.bannerBodySuffix':
    ' reasignados), todo intento adicional de lectura o montaje agrava el daño superficial. Empaqueta el medio en bolsa antiestática junto con este expediente.',
  'lab.hardwareTitle':
    'Identificación del soporte físico para recepción en laboratorio',
  'lab.model': 'Modelo detectado',
  'lab.serial': 'Número de serie (S/N)',
  'lab.interfaceCapacity': 'Interfaz / Capacidad',
  'lab.initialHash': 'Huella SHA-256 inicial',
  'lab.hashRegisteredAtN0': 'Registrada en Nivel 0',
  'lab.checklistTitle': 'Lista de verificación obligatoria antes del envío',
  'lab.check1':
    'No alimentar repetidamente el disco ni intentar congelarlo, golpearlo o abrir la carcasa sellada fuera de sala limpia ISO-5.',
  'lab.check2Prefix': 'Confirmar que nunca se ejecutó ',
  'lab.check2Middle': ', ',
  'lab.check2Suffix':
    ' ni reconstrucción de tabla de particiones sobre el original.',
  'lab.check3Prefix': 'Si existiera cifrado BitLocker (',
  'lab.check3Middle': ': ',
  'lab.check3Suffix':
    '), adjuntar la clave de recuperación de 48 dígitos al laboratorio receptor.',
  'lab.detected': 'Detectado',
  'lab.notDetected': 'No detectado',
  'lab.custodyTitle': 'Registro de Cadena de Custodia en SQLite',
  'lab.custodySubtitle':
    'Adjunta las notas físicas y genera el paquete documental para el laboratorio receptor.',
  'lab.downloadReport': 'Descargar informe custodia (.txt)',
  'lab.registeredPrefix': 'Derivación registrada en base de datos ({date}) · Ticket ',
  'lab.ticketLabel': 'Código de ticket / Expediente',
  'lab.targetLabel': 'Laboratorio receptor asignado',
  'lab.reasonLabel': 'Motivo técnico de parada / derivación',
  'lab.noteLabel':
    'Observaciones del técnico (ruidos, síntomas térmicos, estado del conector)',
  'lab.notePlaceholder':
    'Ej.: Chasquido rítmico tras 4s de encendido; desconectado inmediatamente sin montar particiones...',
  'lab.saving': 'Guardando registro...',
  'lab.save': 'Registrar derivación Nivel 5 y sellar sesión',

  'sev.critical': '✖ Crítico',
  'sev.warning': '▲ Precaución',
  'sev.nominal': '● Nominal',

  'triage.kicker': 'Nivel 0 · Triaje de solo lectura',
  'triage.stability': 'Estabilidad observada',
  'triage.latency': 'Latencia P95 / Timeouts',
  'triage.latencyValue': '{ms} ms · {timeouts} timeouts',
  'triage.bitlocker': 'BitLocker (-FVE-FS-)',
  'triage.bitlockerDetected': 'Detectado en volumen',
  'triage.trim': 'TRIM / SSD probable',
  'triage.trimYes': 'Sí (recuperación limitada)',
  'triage.no': 'No',
  'triage.routeDecision': 'Decisión de ruta recomendada · {route}',
  'triage.findings': 'Hallazgos y limitaciones técnicas',
  'triage.adv.mech.title': 'Síntomas mecánicos detectados en la unidad',
  'triage.adv.mech.explanation':
    'Se registraron reintentos de cabezal, errores no corregibles o tiempos de respuesta anómalos. Seguir leyendo puede agravar el daño físico de los platos.',
  'triage.adv.badSectors.title':
    'Sectores degradados en SMART ({reallocated} reasignados, {pending} pendientes)',
  'triage.adv.badSectors.explanation':
    'La unidad presenta sectores inestables. Se recomienda crear una imagen sector a sector (Nivel 2/3) antes de ejecutar un análisis lógico directo.',
  'triage.adv.criticalAttribute.title':
    'Atributo SMART en estado crítico: {names}',
  'triage.adv.criticalAttribute.explanation':
    'La telemetría SMART marca al menos un atributo en estado crítico (advertencia del controlador, repuesto agotándose, desgaste extremo o temperatura elevada). No se puede confirmar que la unidad sea estable para lecturas intensivas; crea una imagen antes de analizar.',
  'triage.adv.ioInstability.title':
    'Inestabilidad de lectura (P95 {ms} ms · {timeouts} timeouts)',
  'triage.adv.ioInstability.explanation':
    'La latencia elevada indica zonas lentas o bloqueos parciales de lectura. Evita escaneos lógicos repetitivos sobre el disco original.',
  'triage.adv.interface.title':
    'Errores de interfaz/cable (CRC {crc} · timeouts de comando {timeouts})',
  'triage.adv.interface.explanation':
    'Los contadores UDMA CRC y los timeouts de comando suelen indicar cable, puerto, alimentación o puente USB, no necesariamente daño en los platos. Sustituye el cable o adaptador, evita hubs y repite el triaje antes de condenar la unidad. Si además hay sectores pendientes o reasignados, trátalos como daño de media.',
  'triage.adv.bitlocker.title': 'Cifrado BitLocker detectado (-FVE-FS-)',
  'triage.adv.bitlocker.explanation':
    'Una o más particiones muestran la firma de volumen cifrado BitLocker. Sin la clave de recuperación de 48 dígitos o la clave FVEK desbloqueada, los metadatos y archivos no pueden interpretarse en texto claro.',
  'triage.adv.trim.title':
    'Almacenamiento sólido con soporte TRIM / Deallocate probable',
  'triage.adv.trim.explanation':
    'En unidades SSD/NVMe, el sistema operativo envía comandos TRIM al borrar archivos. El controlador puede devolver ceros en los bloques liberados; no es posible garantizar la recuperación de archivos borrados.',
  'triage.adv.smartUnavailable.title': 'Salud SMART desconocida para este disco',
  'triage.adv.smartUnavailable.explanation':
    'El sistema no expuso telemetría SMART utilizable (puente USB, controlador RAID, permisos o firmware). No se puede confirmar que la unidad esté sana. Si los datos son importantes, crea una imagen sectorial antes de recorrer estructuras lógicas.',
  'triage.adv.smartctl.title': 'Telemetría SMART obtenida mediante smartctl',
  'triage.adv.smartctl.explanation':
    'Los IOCTL nativos no expusieron la salud SMART, así que se usó la instalación de smartmontools del sistema en modo de solo lectura. Los valores provienen del JSON de smartctl, no de una lectura directa del controlador por esta aplicación.',
  'triage.adv.mounted.title':
    'Origen montado ({mount}): posibles escrituras del sistema',
  'triage.adv.mounted.explanation':
    'Windows puede escribir metadatos mientras se lee el disco completo, así que la imagen o el análisis pueden capturar un estado incoherente. Para máxima coherencia, usa un bloqueador de escritura o desconecta la unidad del sistema operativo antes de clonar. La lectura de esta aplicación sigue siendo O_RDONLY.',
  'triage.adv.healthy.title':
    'Estado físico nominal para análisis lógico en solo lectura',
  'triage.adv.healthy.explanation':
    'Sin sectores pendientes, timeouts ni síntomas mecánicos. Es seguro continuar al Nivel 1 en modo estricto de solo lectura.',
  'triage.reco.logicalOk.headline':
    'Apto para Análisis Lógico de Solo Lectura (Nivel 1)',
  'triage.reco.logicalOk.detail':
    'La telemetría de estabilidad es nominal. Puedes inspeccionar tablas de particiones y sistemas de archivos en modo estricto de solo lectura.',
  'triage.reco.labStop.headline':
    'DETENER LECTURA — Derivar a laboratorio especializado (Nivel 5)',
  'triage.reco.labStop.detail':
    'Los síntomas mecánicos y errores no corregibles indican riesgo alto de fallo irreversible. Desconecta la unidad y evita cualquier análisis lógico o imagen por software convencional.',
  'triage.reco.deepCritical.headline':
    'Atributo SMART crítico: recomendado imagen profunda (Nivel 3) antes de analizar',
  'triage.reco.deepCritical.detail':
    'La telemetría SMART marca un atributo en estado crítico (advertencia del controlador, repuesto agotándose o temperatura elevada). Realiza primero una imagen sectorial con reintentos sobre un destino sano y reduce las lecturas directas.',
  'triage.reco.deepBadSectors.headline':
    'Recomendado: Imagen profunda con reintentos (Nivel 3) antes de analizar',
  'triage.reco.deepBadSectors.detail':
    'Se detectaron sectores pendientes y timeouts de E/S. Analizar directamente el origen puede forzar reasignaciones o cuelgues. Realiza primero una imagen sectorial en un destino sano.',
  'triage.reco.fastWear.headline':
    'Desgaste SMART elevado: recomendado imagen rápida (Nivel 2) antes de analizar',
  'triage.reco.fastWear.detail':
    'El disco declara un desgaste crítico. Se aconseja priorizar una imagen rápida en un destino sano antes de recorrer estructuras lógicas, evitando pasadas intensivas sobre el origen.',
  'triage.reco.fastImage.headline':
    'Recomendado: Imagen rápida con mapa de sectores (Nivel 2) antes de analizar',
  'triage.reco.fastImage.detail':
    'Existen indicios tempranos de desgaste. Se aconseja clonar primero a imagen en disco sano antes de recorrer estructuras lógicas.',
  'triage.reco.smartUnknown.headline':
    'Salud SMART desconocida: recomendado crear una imagen antes de analizar',
  'triage.reco.smartUnknown.detail':
    'No se pudo leer telemetría SMART del disco. No se puede afirmar que la unidad esté sana; si los datos son importantes, clona primero a una imagen sectorial y trabaja sobre ella.',
  'triage.summary.supported':
    'Latencia P95 {ms} ms · Reasignados: {reallocated} · Pendientes: {pending} · Timeouts: {timeouts}',
  'triage.summary.unknown':
    'Salud SMART desconocida (no expuesta por el disco) · Latencia E/S P95 {ms} ms · Timeouts: {timeouts}',
  'triage.summary.partial':
    'Sin telemetría SMART completa ({interface}) · Latencia P95 {ms} ms',
  'triage.evaluated': 'Evaluado {date}',
  'triage.protocol': 'Protocolo operativo recomendado ({route})',
  'triage.labStep1':
    'Apaga y desconecta la unidad inmediatamente para evitar daños adicionales en platos o cabezales.',
  'triage.labStep2Prefix': 'No ejecutes ',
  'triage.labStep2Suffix':
    ', herramientas de desfragmentación ni software de reconstrucción sobre el disco original.',
  'triage.labStep3Prefix': 'Entrega al laboratorio limpio: modelo (',
  'triage.labStep3Middle': '), S/N (',
  'triage.labStep3Suffix': ') y el informe forense de Nivel 0.',
  'triage.optStep1':
    'Si deseas una copia aislada de seguridad, puedes crear una imagen sector a sector (Nivel 2 o Nivel 3, opcional).',
  'triage.optStep2Prefix':
    'También puedes omitir el clonado y continuar directo al Análisis Lógico (Nivel 1) o Carving de firmas (Nivel 4) en modo ',
  'triage.optStep2Suffix': '.',
  'triage.optStep3Prefix': 'Nunca ejecutes reparación de sistema de archivos (',
  'triage.optStep3Suffix': ') ni montes el volumen en lectura/escritura.',
  'triage.smartTitle': 'Telemetría SMART y salud física',
  'triage.smartSummary': 'Temperatura: {temp} °C · Horas encendido: {hours} h',
  'triage.smartUnknown':
    'Salud SMART desconocida: el disco no expuso telemetría. No se puede afirmar que esté sano; solo se evaluó la respuesta de E/S.',
  'triage.attr': 'Atributo SMART',
  'triage.raw': 'Valor crudo',
  'triage.normalized': 'Normalizado',
  'triage.threshold': 'Umbral',
  'triage.status': 'Estado',
  'triage.reassigned': 'Reasignados:',
  'triage.pending': 'Pendientes:',
  'triage.uncorrectable': 'No corregibles:',
  'triage.blocked':
    'Análisis lógico bloqueado: síntomas mecánicos críticos requieren parar y derivar a laboratorio.',
  'triage.ackRisk':
    'Entiendo la advertencia de estabilidad y asumo el riesgo de ejecutar Nivel 1 en solo lectura antes de realizar una imagen sectorial.',
  'triage.readOnlyPrefix': 'El origen se abrirá estrictamente en modo ',
  'triage.readOnlyMiddle': ' y nunca se ejecutará ',
  'triage.readOnlySuffix': ' ni escrituras.',
  'triage.openLab': 'Abrir Nivel 5 · Protocolo y custodia',
  'triage.openImaging': 'Imagen sectorial (Opcional) · N2/N3',
  'triage.skipImage': 'Omitir imagen · Carving Nivel 4',
  'triage.analyzing': 'Analizando estructuras...',
  'triage.continueN1': 'Continuar a Nivel 1 · Análisis lógico y recuperación',

  'methods.heading': 'Métodos de recuperación',
  'methods.subtitle':
    'El triaje recomienda una ruta. Los bloqueos de seguridad no se pueden saltar, ni siquiera en modo experto.',
  'methods.recommended': 'Recomendado',
  'methods.hardStop':
    'Parada de seguridad: solo se permite la derivación a laboratorio.',
  'methods.expert': 'Modo experto',
  'methods.expertHint':
    'Muestra métodos que el triaje desaconseja. Nunca desbloquea una parada de seguridad.',
  'methods.lockedHard': 'Bloqueado por seguridad',
  'methods.lockedSoft': 'No recomendado por el triaje',
  'methods.lockedSoftDetail':
    'Activa el modo experto para usar este método de todas formas.',
  'methods.ack': 'Asumo el riesgo de leer el original antes de crear una imagen.',
  'methods.n1.title': 'Análisis lógico (Nivel 1)',
  'methods.n1.desc':
    'Explora MBR/GPT y NTFS/FAT32/exFAT en solo lectura y recupera archivos activos y borrados.',
  'methods.n2.title': 'Imagen rápida (Nivel 2)',
  'methods.n2.desc':
    'Clona el medio con mapa sectorial para trabajar después sobre la copia.',
  'methods.n3.title': 'Imagen profunda (Nivel 3)',
  'methods.n3.desc':
    'Pasada con división, reintentos y lectura inversa para medios inestables.',
  'methods.n4.title': 'Carving (Nivel 4)',
  'methods.n4.desc': 'Reconstruye archivos por firmas en el espacio libre o dañado.',
  'methods.n5.title': 'Laboratorio (Nivel 5)',
  'methods.n5.desc': 'Detén las lecturas y entrega la unidad en custodia física.',
  'methods.open': 'Abrir',
  'methods.start': 'Iniciar',
  'methods.expertOn':
    'Modo experto activado: se muestran métodos desaconsejados por el triaje.',
  'methods.footer':
    'El origen se abre en O_RDONLY; no se ejecuta CHKDSK ni se escribe en él.',
  'methods.intent.title': '¿Cuál es tu objetivo?',
  'methods.intent.deleted': 'Archivos borrados',
  'methods.intent.notMounting': 'El disco no monta',
  'methods.intent.noise': 'Hace ruido',
  'methods.intent.clone': 'Solo clonar',
  'methods.intent.badge': 'Para tu objetivo',
  'methods.intent.hint':
    'Sugerencia para tu objetivo: {method}. Los bloqueos de seguridad no cambian.',
  'methods.intent.none':
    'No hay un método seguro para ese objetivo en este estado; usa el laboratorio.',

  'imaging.kicker': 'Niveles 2 y 3 (Opcional) · Adquisición sectorial aislada',
  'imaging.title': 'Clonado de solo lectura con mapa de sectores (Opcional)',
  'imaging.subtitlePrefix':
    'Crear una imagen clonada es totalmente opcional. Si deseas ahorrar espacio o el medio es estable, puedes omitir este paso y trabajar directamente sobre el origen en modo estricto ',
  'imaging.subtitleSuffix': '.',
  'imaging.downloadImage': 'Imagen (.img)',
  'imaging.downloadMap': 'Mapa (.map.json)',
  'imaging.skipToN1': 'Omitir e ir a Nivel 1',
  'imaging.goCarving': 'Ir a Nivel 4 · Carving',
  'imaging.blockedTitle': 'Clonado por software bloqueado por seguridad física',
  'imaging.blockedBody':
    'El triaje Nivel 0 detectó síntomas mecánicos críticos. Ejecutar pasadas de imagen sobre el origen puede destruir cabezales y platos; registra la derivación de Nivel 5.',
  'imaging.goLab': 'Ir a Nivel 5 · Laboratorio',
  'imaging.n2Kicker': 'Nivel 2 · Imagen rápida',
  'imaging.n2Subtitle': 'Pasada frontal sin bloqueo',
  'imaging.n2Title': 'Barrido secuencial con salto de zonas lentas',
  'imaging.n2BodyPrefix':
    'Lee el disco origen abierto en ',
  'imaging.n2BodySuffix':
    ' hacia un destino aislado, omitiendo bloques con timeout para priorizar el rescate inmediato de los sectores sanos.',
  'imaging.blockSize': 'Tamaño de bloque:',
  'imaging.opt16': '16 sectores (8 KiB)',
  'imaging.opt64': '64 sectores (32 KiB)',
  'imaging.opt128': '128 sectores (64 KiB)',
  'imaging.processing': 'Procesando sectores...',
  'imaging.regenerateN2': 'Regenerar imagen Nivel 2',
  'imaging.runN2': 'Ejecutar Nivel 2 · Imagen rápida',
  'imaging.n3Kicker': 'Nivel 3 · Imagen profunda',
  'imaging.n3Subtitle': 'División, lectura inversa y raspado',
  'imaging.n3Title': 'Recuperación dirigida sobre bloques pendientes o dañados',
  'imaging.n3Body':
    'Retoma el mapa sectorial del Nivel 2 y subdivide los bloques omitidos sector por sector, aplicando barrido inverso y reintentos acotados sin reescribir ni fatigar las zonas ya sanas.',
  'imaging.splitPass': 'División binaria (1 sector)',
  'imaging.reversePass': 'Lectura inversa',
  'imaging.retries': 'Reintentos:',
  'imaging.retriesAria': 'Número de reintentos por sector',
  'imaging.refining': 'Refinando mapa sectorial...',
  'imaging.runN3': 'Ejecutar Nivel 3 · Reintentos y lectura inversa',
  'imaging.emptyPrefix': 'Este paso es ',
  'imaging.emptyOptional': 'opcional',
  'imaging.emptyMiddle1':
    ': no se ha creado una imagen clonada en esta sesión. Puedes ejecutar el ',
  'imaging.emptyN23': 'Nivel 2 / Nivel 3',
  'imaging.emptyMiddle2':
    ' si el disco tiene errores físicos, o bien omitir la clonación y analizar archivos en ',
  'imaging.emptyN1': 'Nivel 1',
  'imaging.emptyMiddle3': ' o buscar firmas en ',
  'imaging.emptyN4': 'Nivel 4',
  'imaging.emptySuffix': ' sin duplicar espacio.',
  'imaging.summary': 'Resumen de imagen ({mode})',
  'imaging.modeN3': 'Nivel 3 · Pasada profunda',
  'imaging.modeN2': 'Nivel 2 · Pasada rápida',
  'imaging.passes': 'Pasadas: {passes} · Actualizado {date}',
  'imaging.coveragePrefix': 'Cobertura de lectura: ',
  'imaging.coverageSuffix': ' ({ms} ms)',
  'imaging.recovered': 'Sectores recuperados',
  'imaging.pending': 'Pendientes / Omitidos',
  'imaging.bad': 'Sectores físicos malos',
  'imaging.trimZero': 'Bloques cero TRIM (SSD)',
  'imaging.sourceHash': 'SHA-256 origen{partial}:',
  'imaging.cloneHash': 'SHA-256 clon{partial}:',
  'imaging.partialSuffix': ' (huella parcial)',
  'imaging.partialMatch': '(primeros 64 MiB idénticos; NO cubre el clon completo)',
  'imaging.partialMismatch': '(diferencia en los primeros 64 MiB; el resto no se comparó)',
  'imaging.fullMatch': '(idéntico byte a byte)',
  'imaging.fullMismatch': '(diferencia por sectores malos/cero)',
  'imaging.partialWarning':
    'El hash mostrado es una huella de integridad de los primeros 64 MiB del origen, no del clon completo. Para un disco de {size}, el resto del contenido no está cubierto por esta comparación.',
  'imaging.fullVerifyTitle': 'Verificación completa (SHA-256 estándar)',
  'imaging.origin': 'Origen:',
  'imaging.clone': 'Clon:',
  'imaging.identical': 'Idénticos byte a byte.',
  'imaging.notIdentical': 'El clon no coincide con el origen.',
  'imaging.resumedSuffix': ' · reanudado desde checkpoint',
  'imaging.bitmapTitle': 'Mapa visual de sectores (Bitmap)',
  'imaging.bitmapSubtitle':
    'Haz clic en cualquier bloque para inspeccionar su rango LBA exacto o saltar al inspector hexadecimal.',
  'imaging.legendRecovered': '■ Recuperado (verde)',
  'imaging.legendTrim': '■ Ceros TRIM (gris)',
  'imaging.legendPending': '▲ Pendiente N2 (ámbar)',
  'imaging.legendBad': '✖ Malo físico (rojo)',
  'imaging.cellTitle': 'Bloque #{idx}: LBA {start}..{end} ({status})',
  'imaging.selectedCellPrefix': 'Bloque seleccionado #{idx} · LBA ',
  'imaging.selectedCellMiddle': ' · Estado: ',
  'imaging.inspectLba': 'Inspeccionar LBA {lba} en Hex',
  'imaging.runsTitle': 'Registro de segmentos del mapa sectorial',
  'imaging.runsShown': 'Mostrando {shown} de {total} segmentos contiguos',
  'imaging.filterAll': 'Todos ({count})',
  'imaging.filterIssues': 'Incidencias ({count})',
  'imaging.noIssues':
    'No hay incidencias pendientes ni sectores malos en el filtro seleccionado.',
  'imaging.thStart': 'LBA inicio',
  'imaging.thSectors': 'Sectores',
  'imaging.thAttempts': 'Intentos',
  'imaging.thDetail': 'Detalle / Error',
  'imaging.thInspect': 'Inspección',
  'imaging.statusBad': '✖ Sector malo',
  'imaging.statusPending': '▲ Pendiente N2',
  'imaging.statusTrim': '○ Ceros TRIM',
  'imaging.statusRecovered': '● Recuperado',
  'imaging.readVerified': 'Lectura íntegra verificada',
  'imaging.viewLba': 'Ver LBA {lba}',

  'carve.zipError': 'Error generando paquete ZIP de carving.',
  'carve.zipOk':
    'Paquete ZIP Nivel 4 "{name}" generado con manifiesto SHA-256.',
  'carve.zipExportError': 'Error exportando paquete ZIP de carving.',
  'carve.kicker': 'Nivel 4 · Recuperación en imagen y carving de firmas',
  'carve.activeSource': 'Fuente activa:',
  'carve.cloneSource': 'Imagen clonada ({mode})',
  'carve.modeN3': 'Nivel 3',
  'carve.modeN2': 'Nivel 2',
  'carve.sourceDevice': '{name} (Solo lectura O_RDONLY)',
  'carve.title': 'Reconstrucción por cabeceras y pies de archivo',
  'carve.body':
    'Busca firmas binarias directamente en el espacio no asignado cuando las tablas $MFT o FAT fueron borradas o sobrescritas. Se ejecuta preferiblemente sobre el clon aislado de Nivel 2/3.',
  'carve.scanning': 'Escaneando firmas...',
  'carve.run': 'Ejecutar Nivel 4 · Carving de firmas',
  'carve.sigSet': 'Conjunto de firmas ({count}/17):',
  'carve.all': 'Todas (17)',
  'carve.docsDb': 'Docs / DB',
  'carve.media': 'Multimedia',
  'carve.preferClone': 'Trabajar sobre clon aislado N2/N3 (recomendado)',
  'carve.noClonePrefix':
    'Sin clon previo: lectura directa sobre el origen en modo ',
  'carve.noCloneSuffix': '',
  'carve.resultsTitle': 'Artefactos reconstruidos',
  'carve.resultsCount': '{count} resultado(s)',
  'carve.packaging': 'Empaquetando...',
  'carve.exportSelection': 'Exportar selección ZIP ({count})',
  'carve.exportAll': 'Exportar todo Carving (.zip)',
  'carve.emptyRun':
    'Pulsa "Ejecutar Nivel 4 · Carving de firmas" para localizar archivos huérfanos (imágenes, Office/PDF, audio/vídeo MP4/AVI/WAV/MP3, SQLite o binarios) en los sectores libres.',
  'carve.emptyFilter':
    'No hay artefactos con la firma seleccionada en el filtro.',
  'carve.select': 'Seleccionar',
  'carve.thFile': 'Archivo reconstruido',
  'carve.thSignature': 'Firma',
  'carve.thSize': 'Tamaño',
  'carve.thStructure': 'Estructura / Confianza',
  'carve.thActions': 'Acciones',
  'carve.selectFile': 'Seleccionar {name}',
  'carve.header': 'Cabecera: {hex}',
  'carve.openLbaTitle': 'Abrir este LBA en el inspector hexadecimal',
  'carve.footerValid': 'Pie válido',
  'carve.partial': 'Parcial',
  'carve.fromClone': 'Extraído del clon',
  'carve.readOnlySource': 'Solo lectura origen',
  'carve.copySha': 'Copiar SHA-256 completo',
  'carve.view': 'Ver',
  'carve.download': 'Descargar',
  'carve.previewAria': 'Vista previa de {name}',
  'carve.previewKicker':
    'Vista previa artefacto reconstruido · {sig} · LBA {lba} · {size}',
  'carve.closePreview': 'Cerrar vista previa carving',
  'carve.shaLabel': 'SHA-256:',
  'carve.headerLabel': 'Cabecera:',
  'carve.footerLabel': 'Pie de firma:',
  'carve.footerIntact': 'Íntegro y verificado',

  'explore.catDocumento': 'Documentos',
  'explore.catImagen': 'Imágenes',
  'explore.catAudioVideo': 'Audio / Vídeo',
  'explore.catComprimido': 'Comprimidos',
  'explore.catBaseDatos': 'Bases de datos',
  'explore.catSistema': 'Sistema / Ejecutables',
  'explore.catOtro': 'Otros',
  'explore.deepErrorRun': 'Error ejecutando escaneo profundo.',
  'explore.deepError': 'Error en escaneo profundo.',
  'explore.rawErrorRun': 'Error ejecutando búsqueda cruda.',
  'explore.rawError': 'Error buscando patrón en disco.',
  'explore.entropyErrorRun': 'Error calculando entropía.',
  'explore.entropyError': 'Error calculando entropía Shannon.',
  'explore.partitions': 'Particiones',
  'explore.activeFiles': 'Archivos activos',
  'explore.deletedFiles': 'Archivos borrados',
  'explore.exports': 'Exportaciones verificadas',
  'explore.tabLogical': 'Explorador Lógico y Particiones',
  'explore.tabDeep': 'Particiones Perdidas y $MFT Huérfano',
  'explore.tabRaw': 'Buscador Crudo (ASCII / UTF-16LE / HEX)',
  'explore.tabEntropy': 'Mapa de Entropía Shannon',
  'explore.deepTitle':
    'Escáner profundo de volúmenes perdidos y registros $MFT huérfanos',
  'explore.deepBodyPrefix':
    'Explora todo el dispositivo sector por sector buscando cabeceras VBR primarias y copias de respaldo NTFS/FAT32/exFAT/BitLocker aunque la tabla MBR/GPT haya sido borrada, y reconstruye registros ',
  'explore.deepBodySuffix': ' dispersos.',
  'explore.deepScanning': 'Escaneando sectores...',
  'explore.deepRun': 'Ejecutar escaneo profundo',
  'explore.candidates': 'Candidatos de partición',
  'explore.importedPartitions': 'Particiones nuevas importadas',
  'explore.orphanMft': 'Registros $MFT huérfanos',
  'explore.addedFiles': 'Archivos añadidos al árbol',
  'explore.thSystem': 'Sistema',
  'explore.thEstCapacity': 'Capacidad est.',
  'explore.thDetail': 'Detalle',
  'explore.alreadyMapped': 'Ya mapeada',
  'explore.newLost': 'Nueva / Perdida',
  'explore.backupSuffix': ' (Copia backup)',
  'explore.rawTitle':
    'Buscador binario en disco completo (ASCII / UTF-16LE Windows / Hexadecimal)',
  'explore.rawBodyPrefix':
    'Localiza cadenas de texto, nombres en registros Unicode NTFS (',
  'explore.rawBodyMiddle':
    ') o firmas hexadecimales exactas directamente en sectores sin depender del índice de carpetas.',
  'explore.rawEncodingAria': 'Codificación de búsqueda',
  'explore.rawEncodingHex': 'Bytes HEX (ej: 25 50 44 46)',
  'explore.rawQueryAria': 'Término de búsqueda de bytes',
  'explore.rawPlaceholderHex': 'Ej: 89 50 4E 47 0D 0A 1A 0A',
  'explore.rawPlaceholder': 'Ej: confidencial o %PDF-1.',
  'explore.searching': 'Buscando...',
  'explore.searchRun': 'Buscar en sectores',
  'explore.rawSummary':
    '{matches} coincidencia(s) encontrada(s) · {bytes} escaneados en O_RDONLY',
  'explore.thOffsetHex': 'Offset Hex',
  'explore.thContext': 'Contexto ASCII',
  'explore.openLba': 'Abrir LBA {lba}',
  'explore.entropyTitle':
    'Mapa de Entropía Shannon por regiones (Detección de cifrado, TRIM y datos)',
  'explore.entropyBody':
    'Evalúa la aleatoriedad (0.00 a 8.00 bits/byte) para distinguir regiones borradas/TRIM (0 bits), texto y tablas MFT/FAT (baja entropía) frente a archivos multimedia comprimidos o volúmenes cifrados BitLocker (>7.2 bits).',
  'explore.calculating': 'Calculando...',
  'explore.recalc': 'Recalcular mapa',
  'explore.avgEntropyPrefix': 'Entropía media global:',
  'explore.avgEntropySuffix': ' bits/byte',
  'explore.legendEmpty': '■ Vacío / TRIM (gris)',
  'explore.legendStructured': '■ Estructurado / Texto (azul)',
  'explore.legendMedia': '■ Multimedia / Binario (ámbar)',
  'explore.legendEncrypted': '■ Cifrado / Comprimido (rojo)',
  'explore.segTitle':
    'Seg #{idx} · LBA {start}..{end} · {bits} bits/byte · {pct}% ceros ({classification})',
  'explore.partTitle': 'Particiones detectadas (Nivel 1)',
  'explore.partSubtitle':
    'Lectura directa de MBR/EBR/GPT y cabeceras de volumen sin modificar sectores del origen',
  'explore.inspectMbr': 'Inspeccionar MBR (LBA 0)',
  'explore.lbaMap': 'Mapa LBA del dispositivo (0 .. {last})',
  'explore.partCount': '{count} partición(es)',
  'explore.mbrTitle': 'Cabecera MBR/GPT · LBA 0..{last}',
  'explore.partTitleAttr': 'Partición #{idx} ({fs}) · LBA {start}..{end}',
  'explore.partBar': '#{idx} {fs} ({size})',
  'explore.noPartitions':
    'No se encontraron particiones válidas en esta imagen. Prueba inspeccionando el sector LBA 0.',
  'explore.thScheme': 'Esquema',
  'explore.thLabelType': 'Etiqueta / Tipo',
  'explore.thFilesystem': 'Sistema de archivos',
  'explore.thCapacity': 'Capacidad',
  'explore.bitlockerFlag': '▲ BitLocker (-FVE-FS-)',
  'explore.cluster': 'Clúster {bytes} B ({spc}×{bps} B)',
  'explore.vbrLba': 'VBR LBA {lba}',
  'explore.meta': 'Meta',
  'explore.metaLba': '{label} LBA {lba}',
  'explore.fileTitle': 'Explorador de archivos existentes y borrados',
  'explore.fileCount': '{count} archivos',
  'explore.deletedCount': '{count} borrados detectados',
  'explore.selectDeleted': 'Seleccionar borrados ({count})',
  'explore.packagingZip': 'Empaquetando ZIP...',
  'explore.exportSelected': 'Exportar {count} seleccionado(s) (.zip)',
  'explore.filterAll': 'Todos',
  'explore.filterDeleted': 'Solo borrados',
  'explore.filterActive': 'Activos',
  'explore.filterPartitionAria': 'Filtrar por partición',
  'explore.allPartitions': 'Todas las particiones',
  'explore.partitionOption': 'Partición #{idx} ({fs})',
  'explore.filterConfidenceAria': 'Filtrar por recuperabilidad',
  'explore.confidenceAll': 'Toda recuperabilidad',
  'explore.confidenceRecoverable': 'Recuperables (Alta / Media)',
  'explore.confidenceDegraded': 'Degradados / Sobrescritos (Baja / Nula)',
  'explore.sortAria': 'Ordenar archivos',
  'explore.sortPath': 'Orden: Ruta',
  'explore.sortSize': 'Orden: Mayor tamaño',
  'explore.sortConfidence': 'Orden: Confianza',
  'explore.filterCategoryAria': 'Filtrar por categoría',
  'explore.allCategories': 'Todas las categorías',
  'explore.hideDuplicates': 'Sin duplicados',
  'explore.searchAria': 'Buscar archivo por ruta o nombre',
  'explore.searchPlaceholder': 'Buscar ruta o nombre...',
  'explore.root': 'Raíz',
  'explore.folderTree': 'Árbol de carpetas',
  'explore.rootPath': '/ (Raíz)',
  'explore.deletedMark': '({count}×)',
  'explore.noEntries':
    'No hay entradas que coincidan con el filtro actual o el volumen está cifrado / sin metadatos legibles.',
  'explore.selectAll': 'Seleccionar todos los recuperables',
  'explore.thPath': 'Ruta lógica',
  'explore.thRecord': 'Registro',
  'explore.thConfidence': 'Recuperabilidad',
  'explore.enterFolder': 'Entrar en {path}',
  'explore.modified': 'Modificado {date}',
  'explore.deletedFlag': '▲ Borrado',
  'explore.activeFlag': '● Activo',
  'explore.residentSuffix': ' · Residente',
  'explore.preview': 'Vista previa',
  'explore.extracting': 'Extrayendo...',
  'explore.recover': 'Recuperar',
  'explore.directory': 'Directorio',
  'explore.noBlocks': 'Sin bloques',
  'explore.previewKicker':
    'Inspección en solo lectura · {record} · {fs}',
  'explore.closePreview': 'Cerrar vista previa',
  'explore.size': 'Tamaño: {size}',
  'explore.allocation': 'Asignación:',
  'explore.resident': 'Residente en registro $MFT',
  'explore.extents': '{count} extensión(es) de clústeres',
  'explore.shaShort': 'SHA-256: {hash}...',
  'explore.dataRuns': 'Mapa de clústeres (Data Runs)',
  'explore.extent':
    'Extensión #{idx}: Clúster inicial {lcn} · {count} clúster(es) · Offset 0x{offset} ({bytes} B)',
  'explore.viewSectorHex': 'Ver sector LBA {lba} en Hex',
  'explore.loadingPreview':
    'Leyendo contenido en memoria sin modificar origen...',
  'explore.utf8': 'Contenido UTF-8 legible',
  'explore.firstBytes': 'Primeros {count} bytes (Hexadecimal)',
  'explore.exportsTitle': 'Archivos exportados a unidad destino aislada',
  'explore.exportsSubtitle':
    'Verificados mediante hash SHA-256 sin escribir en el dispositivo de origen',
  'explore.copied': 'Copiado',
  'explore.copyHash': 'Copiar hash',
  'explore.downloadRecovered': 'Descargar copia recuperada',
  'explore.hexTitle': 'Inspector hexadecimal de sectores (Solo lectura)',
  'explore.hexVbr': 'LBA {lba} · VBR #{idx}',
  'explore.prevSector': 'Sector anterior',
  'explore.nextSector': 'Sector siguiente',
  'explore.reading': 'Leyendo...',
  'explore.readSector': 'Leer sector',
  'explore.bytesRead': '{count} bytes leídos',
  'explore.signatures': 'Firmas: {list}',
  'explore.hexEmpty':
    'Pulsa «Inspeccionar MBR (LBA 0)», haz clic en el mapa LBA o en «Ver VBR LBA» para visualizar los bytes crudos del sector.',

  'route.level1': 'Nivel 1 · Análisis lógico solo lectura',
  'route.level2': 'Nivel 2 · Imagen rápida con mapa',
  'route.level3': 'Nivel 3 · Imagen profunda con reintentos',
  'route.level5': 'Nivel 5 · Derivación a laboratorio',
} as const;
