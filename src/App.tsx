import {
  Accessibility,
  Check,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ClipboardList,
  Contrast,
  Database,
  Globe2,
  HardDrive,
  Heart,
  HeartHandshake,
  History,
  Image as ImageIcon,
  Info,
  Layers,
  type LucideIcon,
  Mail,
  Monitor,
  Moon,
  MoreHorizontal,
  RefreshCw,
  ShieldCheck,
  Sun,
  Type,
  Upload,
  Usb,
  Wand2,
  X,
} from 'lucide-react';
import {useCallback, useEffect, useRef, useState, type KeyboardEvent as ReactKeyboardEvent} from 'react';
import {ArchitectureView} from './components/ArchitectureView.tsx';
import {CarvingView} from './components/CarvingView.tsx';
import {ExplorerView, type FilePreviewData} from './components/ExplorerView.tsx';
import {ImagingView} from './components/ImagingView.tsx';
import {LabReferralView} from './components/LabReferralView.tsx';
import {StageNav} from './components/StageNav.tsx';
import {buildStageNavItems, type StageNavItem} from './stageNav.ts';
import {TriageView} from './components/TriageView.tsx';
import {withToken} from './security.ts';
import {
  DONATION_EMAIL,
  DONATION_PRESET_AMOUNTS,
  buildDonationMailto,
  buildPayPalDonationUrl,
} from './donation.ts';
import {getLocale, setLocale, t, type Locale, type MessageKey} from './i18n.ts';
import {
  DEFAULT_ACCESSIBILITY,
  fetchStoredPreferences,
  saveStoredPreferences,
  type AccessibilitySettings,
} from './preferences.ts';
import {
  type CarvedSignatureType,
  type DeviceRole,
  type DiskDevice,
  type DiskPartitionInfo,
  type EngineProgressEvent,
  formatBytes,
  formatIsoShort,
  routeLabel,
  type SectorHexDump,
  type SessionDetail,
  type SessionSummary,
  type SystemVolumeInfo,
} from './types.ts';

type NavTab = 'wizard' | 'sessions' | 'audit' | 'architecture';
type WizardStage = 'select_device' | 'triage' | 'explorer' | 'imaging' | 'carving' | 'lab_referral';
type OptionsPanel = 'credits' | 'accessibility' | 'donations' | null;

/** Carga las preferencias de accesibilidad guardadas, validando cada valor. */
function loadAccessibilitySettings(): AccessibilitySettings {
  if (typeof window === 'undefined') return DEFAULT_ACCESSIBILITY;
  try {
    const raw = window.localStorage.getItem('zainder.accessibility');
    if (!raw) return DEFAULT_ACCESSIBILITY;
    const saved = JSON.parse(raw) as Partial<AccessibilitySettings>;
    return {
      theme: saved.theme === 'dark' ? 'dark' : 'light',
      fontScale:
        saved.fontScale === 'large' || saved.fontScale === 'xlarge'
          ? saved.fontScale
          : 'normal',
      dyslexia: saved.dyslexia === true,
      highContrast: saved.highContrast === true,
    };
  } catch {
    return DEFAULT_ACCESSIBILITY;
  }
}

/** Estilo compartido de los botones segmentados del panel de accesibilidad. */
function optionButtonClass(active: boolean): string {
  return `inline-flex items-center justify-center gap-1.5 px-2 py-1.5 text-xs font-medium rounded-md border transition-colors cursor-pointer ${
    active
      ? 'bg-blue-50 border-blue-300 text-blue-900'
      : 'bg-white border-slate-200 text-slate-600 hover:bg-slate-50'
  }`;
}

/**
 * Navegación de teclado estándar de un menú ARIA: flechas con vuelta circular,
 * Home/End y cierre con Tab. Escape se gestiona en el efecto global del menú
 * para devolver el foco al botón que lo abrió.
 */
function handleMenuNavigation(
  event: ReactKeyboardEvent<HTMLElement>,
  itemSelector: string,
  close: () => void,
  trigger: HTMLElement | null,
): void {
  const items = Array.from(
    event.currentTarget.querySelectorAll<HTMLElement>(itemSelector),
  ).filter((item) => item.offsetParent !== null);
  if (items.length === 0) return;
  const current = items.indexOf(document.activeElement as HTMLElement);
  const focusAt = (index: number) => {
    event.preventDefault();
    items[(index + items.length) % items.length].focus();
  };
  switch (event.key) {
    case 'ArrowDown':
      focusAt(current < 0 ? 0 : current + 1);
      break;
    case 'ArrowUp':
      focusAt(current < 0 ? items.length - 1 : current - 1);
      break;
    case 'Home':
      focusAt(0);
      break;
    case 'End':
      focusAt(items.length - 1);
      break;
    case 'Tab':
      close();
      // Devolver el foco al botón antes de que el navegador procese Tab hace
      // que el foco continúe desde el botón y no desde el principio del
      // documento (los elementos del menú ya no existen al cerrarse).
      trigger?.focus();
      break;
    default:
      break;
  }
}

/** Navegación principal: cada sección tiene un icono con color discreto. */
const NAV_ITEMS: Array<{
  id: NavTab;
  labelKey: MessageKey;
  icon: LucideIcon;
  activeTone: string;
  idleTone: string;
}> = [
  {
    id: 'wizard',
    labelKey: 'nav.wizard',
    icon: Wand2,
    activeTone: 'text-blue-600',
    idleTone: 'text-blue-500/70',
  },
  {
    id: 'sessions',
    labelKey: 'nav.sessions',
    icon: History,
    activeTone: 'text-violet-600',
    idleTone: 'text-violet-500/70',
  },
  {
    id: 'audit',
    labelKey: 'nav.audit',
    icon: ClipboardList,
    activeTone: 'text-amber-600',
    idleTone: 'text-amber-500/70',
  },
  {
    id: 'architecture',
    labelKey: 'nav.architecture',
    icon: Layers,
    activeTone: 'text-emerald-600',
    idleTone: 'text-emerald-500/70',
  },
];

/**
 * Aspecto de cada grupo de discos: icono, color del icono y fondo tenue del
 * contenedor. Tonos discretos (azul/verde/ámbar/violeta) para distinguir los
 * grupos sin romper la estética sobria.
 */
const DEVICE_ROLE_VISUAL: Record<
  DeviceRole,
  {icon: LucideIcon; iconClass: string; badgeClass: string}
> = {
  os: {
    icon: Monitor,
    iconClass: 'text-blue-600',
    badgeClass: 'bg-blue-50 border-blue-100',
  },
  data: {
    icon: Database,
    iconClass: 'text-emerald-600',
    badgeClass: 'bg-emerald-50 border-emerald-100',
  },
  external: {
    icon: Usb,
    iconClass: 'text-amber-600',
    badgeClass: 'bg-amber-50 border-amber-100',
  },
  image: {
    icon: ImageIcon,
    iconClass: 'text-violet-600',
    badgeClass: 'bg-violet-50 border-violet-100',
  },
  sample: {
    icon: ImageIcon,
    iconClass: 'text-violet-600',
    badgeClass: 'bg-violet-50 border-violet-100',
  },
};

/**
 * Lee una respuesta como JSON comprobando primero que el cuerpo no venga
 * vacío. `Response.json()` lanza "Unexpected end of JSON input" cuando el
 * motor local responde 200/500 sin cuerpo; aquí lo convertimos en un mensaje
 * accionable en español.
 */
async function readJson<T>(res: Response): Promise<T> {
  const text = await res.text();
  if (!text.trim()) {
    throw new Error(t('msg.noData', {status: res.status}));
  }
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new Error(t('msg.invalidResponse', {status: res.status}));
  }
}

const delay = (ms: number) => new Promise<void>((resolve) => window.setTimeout(resolve, ms));

/** Orden de presentación de los grupos de discos. */
const DEVICE_ROLE_ORDER: DeviceRole[] = ['os', 'data', 'external', 'image', 'sample'];

const DEVICE_GROUP_LABEL: Record<DeviceRole, MessageKey> = {
  os: 'select.groupOs',
  data: 'select.groupData',
  external: 'select.groupExternal',
  image: 'select.groupImages',
  sample: 'select.groupImages',
};

/** Rol efectivo de un origen (el backend lo envía; si falta, se infiere). */
function inferDeviceRole(dev: DiskDevice): DeviceRole {
  if (dev.deviceRole) return dev.deviceRole;
  if (dev.isSampleLabImage) return 'sample';
  if (dev.interfaceType === 'RAW_IMAGE') return 'image';
  if (dev.interfaceType === 'USB_FLASH' || dev.interfaceType === 'SD_CARD') return 'external';
  return 'data';
}

/**
 * Agrupa y ordena los discos: primero el del sistema operativo, después los de
 * datos, luego los externos y, al final, imágenes y muestras. Dentro de cada
 * grupo se ordena por capacidad descendente.
 */
function groupDevicesByRole(devices: DiskDevice[]): Array<{role: DeviceRole; devices: DiskDevice[]}> {
  const groups = new Map<DeviceRole, DiskDevice[]>();
  for (const dev of devices) {
    const role = inferDeviceRole(dev);
    // Imágenes y muestras comparten grupo en la interfaz.
    const bucketRole: DeviceRole = role === 'sample' ? 'image' : role;
    const bucket = groups.get(bucketRole);
    if (bucket) bucket.push(dev);
    else groups.set(bucketRole, [dev]);
  }
  return DEVICE_ROLE_ORDER.filter((role) => groups.has(role)).map((role) => ({
    role,
    devices: (groups.get(role) ?? []).sort(
      (a, b) => b.capacityBytes - a.capacityBytes || a.displayName.localeCompare(b.displayName),
    ),
  }));
}

/** Número de disco físico asociado a un dispositivo, si se puede deducir. */
function deviceDiskNumber(dev: DiskDevice, partitions: DiskPartitionInfo[]): number | null {
  const physical = /^sys-PhysicalDrive(\d+)$/i.exec(dev.deviceId);
  if (physical) return Number(physical[1]);
  if (dev.mountPoint) {
    const letter = dev.mountPoint.replace(/:$/, '').toUpperCase();
    const partition = partitions.find(
      (item) => (item.driveLetter ?? '').toUpperCase() === letter,
    );
    if (partition) return partition.diskNumber;
  }
  return null;
}

/** Particiones visibles de un dispositivo; las ocultas solo con el conmutador. */
function partitionsForDevice(
  dev: DiskDevice,
  partitions: DiskPartitionInfo[],
  showHidden: boolean,
): DiskPartitionInfo[] {
  const diskNumber = deviceDiskNumber(dev, partitions);
  if (diskNumber === null) return [];
  return partitions
    .filter((item) => item.diskNumber === diskNumber && (showHidden || !item.isHidden))
    .sort((a, b) => a.partitionNumber - b.partitionNumber);
}

/** Formatea una partición para mostrarla en la lista. */
function partitionLabel(partition: DiskPartitionInfo): string {
  if (partition.driveLetter) return `${partition.driveLetter}:`;
  return t('select.hiddenPartition');
}

export default function App() {
  const [activeNav, setActiveNav] = useState<NavTab>('wizard');
  const [wizardStage, setWizardStage] = useState<WizardStage>('select_device');

  const [devices, setDevices] = useState<DiskDevice[]>([]);
  const [partitions, setPartitions] = useState<DiskPartitionInfo[]>([]);
  const [systemVolumes, setSystemVolumes] = useState<SystemVolumeInfo[]>([]);
  const [devicesLoaded, setDevicesLoaded] = useState(false);
  const [devicesScope, setDevicesScope] = useState<'system' | 'samples' | null>(null);
  const [showHidden, setShowHidden] = useState(false);
  const [expandedDeviceId, setExpandedDeviceId] = useState<string | null>(null);
  const [sessions, setSessions] = useState<SessionSummary[]>([]);
  const [activeSession, setActiveSession] = useState<SessionDetail | null>(null);

  const [loadingDevices, setLoadingDevices] = useState(false);
  const [runningTriageId, setRunningTriageId] = useState<string | null>(null);
  const [analyzing, setAnalyzing] = useState(false);
  const [verifyingFull, setVerifyingFull] = useState(false);
  const [uploading, setUploading] = useState(false);
  const [progressEvent, setProgressEvent] = useState<EngineProgressEvent | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [noticeBanner, setNoticeBanner] = useState<string | null>(null);
  const [auditFilter, setAuditFilter] = useState<'all' | 'alerts'>('all');
  const [auditQuery, setAuditQuery] = useState('');
  const [externalHexJump, setExternalHexJump] = useState<{lba: number; seq: number} | null>(null);

  const [optionsOpen, setOptionsOpen] = useState(false);
  const [optionsPanel, setOptionsPanel] = useState<OptionsPanel>(null);
  const [donationAmount, setDonationAmount] = useState<number | null>(null);
  const [accessibility, setAccessibility] = useState<AccessibilitySettings>(loadAccessibilitySettings);
  const [locale, setLocaleState] = useState<Locale>(getLocale);
  const [languageOpen, setLanguageOpen] = useState(false);
  const [prefsLoaded, setPrefsLoaded] = useState(false);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const sseRef = useRef<EventSource | null>(null);
  const optionsRef = useRef<HTMLDivElement | null>(null);
  const languageRef = useRef<HTMLDivElement | null>(null);
  const optionsButtonRef = useRef<HTMLButtonElement | null>(null);
  const languageButtonRef = useRef<HTMLButtonElement | null>(null);
  const optionsMenuRef = useRef<HTMLDivElement | null>(null);
  const languageMenuRef = useRef<HTMLDivElement | null>(null);

  // Cambia el idioma de la interfaz y fuerza el re-render del árbol. Devuelve
  // el foco al botón porque el elemento enfocado desaparece al cerrar el menú.
  const changeLocale = (next: Locale) => {
    setLocale(next);
    setLocaleState(next);
    setLanguageOpen(false);
    languageButtonRef.current?.focus();
  };

  // Recupera las preferencias que persisten entre reinicios (idioma y
  // accesibilidad). Mientras no termina, no se guarda nada para no sobrescribir
  // el archivo con los valores por defecto.
  useEffect(() => {
    let cancelled = false;
    void (async () => {
      const stored = await fetchStoredPreferences();
      if (cancelled) return;
      if (stored?.accessibility) setAccessibility(stored.accessibility);
      if (stored?.locale) {
        setLocale(stored.locale);
        setLocaleState(stored.locale);
      }
      setPrefsLoaded(true);
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  // Aplica el idioma activo al documento y a su título.
  useEffect(() => {
    document.documentElement.lang = locale;
    document.title = t('app.documentTitle');
  }, [locale]);

  // Aplica tema, tamaño de letra, tipografía y contraste al documento.
  useEffect(() => {
    const root = document.documentElement;
    root.dataset.theme = accessibility.theme;
    root.dataset.contrast = accessibility.highContrast ? 'high' : 'normal';
    root.dataset.dyslexia = accessibility.dyslexia ? 'true' : 'false';
    root.style.fontSize =
      accessibility.fontScale === 'xlarge'
        ? '118.75%'
        : accessibility.fontScale === 'large'
          ? '109.375%'
          : '100%';
    try {
      window.localStorage.setItem('zainder.accessibility', JSON.stringify(accessibility));
    } catch {
      // Sin almacenamiento disponible: las preferencias duran solo la sesión.
    }
  }, [accessibility]);

  // Guarda idioma y accesibilidad en el proceso local. `localStorage` no
  // sobrevive al cambio de puerto de la WebView, así que este archivo es la
  // fuente de verdad entre reinicios.
  useEffect(() => {
    if (!prefsLoaded) return;
    void saveStoredPreferences({locale, accessibility});
  }, [prefsLoaded, locale, accessibility]);

  // Cierra el menú de opciones al pulsar fuera o con Escape. Escape devuelve el
  // foco al botón de opciones para que el teclado no se quede en el vacío.
  useEffect(() => {
    if (!optionsOpen) return;
    const handlePointerDown = (event: Event) => {
      const target = event.target;
      if (
        optionsRef.current &&
        target instanceof Node &&
        !optionsRef.current.contains(target)
      ) {
        setOptionsOpen(false);
        setOptionsPanel(null);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setOptionsOpen(false);
        setOptionsPanel(null);
        optionsButtonRef.current?.focus();
      }
    };
    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('touchstart', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('touchstart', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [optionsOpen]);

  // Cierra el selector de idioma al pulsar fuera o con Escape (con foco de
  // vuelta al botón).
  useEffect(() => {
    if (!languageOpen) return;
    const handlePointerDown = (event: Event) => {
      const target = event.target;
      if (
        languageRef.current &&
        target instanceof Node &&
        !languageRef.current.contains(target)
      ) {
        setLanguageOpen(false);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setLanguageOpen(false);
        languageButtonRef.current?.focus();
      }
    };
    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('touchstart', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('touchstart', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [languageOpen]);

  // Al abrir un menú, el foco entra en su primer elemento (patrón ARIA de
  // menús). Al cambiar de subpanel, el foco pasa al primer control, que es
  // «Volver».
  useEffect(() => {
    if (!languageOpen) return;
    languageMenuRef.current
      ?.querySelector<HTMLElement>('[role="menuitemradio"]')
      ?.focus();
  }, [languageOpen]);

  useEffect(() => {
    if (!optionsOpen) return;
    const container = optionsMenuRef.current;
    const first =
      optionsPanel === null
        ? container?.querySelector<HTMLElement>('[role="menuitem"]')
        : container?.querySelector<HTMLElement>('button');
    first?.focus();
  }, [optionsOpen, optionsPanel]);

  const loadSessions = useCallback(async () => {
    try {
      const sesRes = await fetch('/api/sessions');
      const sesData = (await sesRes.json()) as {sessions?: SessionSummary[]};
      if (sesData.sessions) setSessions(sesData.sessions);
    } catch {
      // Ignore silent session refresh error on mount
    }
  }, []);

  const loadDevices = useCallback(async (scope: 'system' | 'samples' = 'system') => {
    setLoadingDevices(true);
    setErrorBanner(null);
    let lastError: Error | null = null;
    // La enumeración WMI/raw puede tardar o devolver un cuerpo vacío si el
    // motor acaba de arrancar; reintentamos antes de mostrar el error.
    for (let attempt = 0; attempt < 3; attempt += 1) {
      try {
        const devRes = await fetch(`/api/devices?scope=${encodeURIComponent(scope)}`);
        const devData = await readJson<{
          devices?: DiskDevice[];
          systemVolumes?: SystemVolumeInfo[];
          partitions?: DiskPartitionInfo[];
          error?: string;
        }>(devRes);
        if (!devRes.ok) throw new Error(devData.error ?? t('msg.devicesError'));
        setDevices(devData.devices ?? []);
        setSystemVolumes(devData.systemVolumes ?? []);
        setPartitions(devData.partitions ?? []);
        setDevicesLoaded(true);
        setDevicesScope(scope);
        lastError = null;
        break;
      } catch (err) {
        const authMissing = !window.__zainderWithToken && !window.__ZAINDER_TOKEN__;
        lastError = authMissing
          ? new Error(t('msg.authBootstrap'))
          : err instanceof Error
            ? err
            : new Error(t('msg.engineUnreachable'));
        // Reintentar no arregla un canal sin token: el 401 se repetiría.
        if (authMissing) break;
        if (attempt < 2) await delay(400);
      }
    }
    if (lastError) setErrorBanner(lastError.message);
    setLoadingDevices(false);
  }, []);

  useEffect(() => {
    // Si el script de arranque no llegó a ejecutarse, ninguna llamada /api/*
    // llevará el token y el motor responderá 401. Se avisa con una causa
    // accionable en lugar de mostrar el error crudo del servidor.
    if (!window.__zainderWithToken && !window.__ZAINDER_TOKEN__) {
      setErrorBanner(t('msg.authBootstrap'));
    }
    void loadSessions();
    // Enumerar al arrancar para que el usuario vea de inmediato sus unidades
    // (físicas y volúmenes montados) sin tener que pulsar el botón.
    void loadDevices('system');
    return () => {
      sseRef.current?.close();
    };
  }, [loadDevices, loadSessions]);

  const attachProgressStream = (sessionId: string) => {
    sseRef.current?.close();
    const es = new EventSource(withToken(`/api/sessions/${encodeURIComponent(sessionId)}/events`));
    es.onmessage = (msg) => {
      try {
        const ev = JSON.parse(msg.data) as EngineProgressEvent;
        setProgressEvent(ev);
      } catch {
        // Ignore malformed SSE keepalive
      }
    };
    sseRef.current = es;
  };

  const handleUploadImage = async (file: File) => {
    setUploading(true);
    setErrorBanner(null);
    setNoticeBanner(null);
    try {
      const form = new FormData();
      form.append('image', file);
      const res = await fetch('/api/devices/upload', {method: 'POST', body: form});
      const data = (await res.json()) as {
        device?: DiskDevice;
        devices?: DiskDevice[];
        systemVolumes?: SystemVolumeInfo[];
        partitions?: DiskPartitionInfo[];
        error?: string;
      };
      if (!res.ok) {
        throw new Error(data.error ?? t('msg.uploadFailed'));
      }
      if (data.devices) {
        setDevices(data.devices);
        setDevicesLoaded(true);
        setDevicesScope('system');
      }
      if (data.systemVolumes) setSystemVolumes(data.systemVolumes);
      if (data.partitions) setPartitions(data.partitions);
      setNoticeBanner(t('msg.uploadOk', {name: file.name}));
      setActiveNav('wizard');
      setWizardStage('select_device');
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : t('msg.uploadFailedImg'));
    } finally {
      setUploading(false);
    }
  };

  const handleDeleteUploadedDevice = async (deviceId: string, name: string) => {
    setErrorBanner(null);
    setNoticeBanner(null);
    try {
      const res = await fetch(`/api/devices/uploaded/${encodeURIComponent(deviceId)}`, {
        method: 'DELETE',
      });
      const data = (await res.json()) as {
        devices?: DiskDevice[];
        systemVolumes?: SystemVolumeInfo[];
        partitions?: DiskPartitionInfo[];
        error?: string;
      };
      if (!res.ok) {
        throw new Error(data.error ?? t('msg.imageDeleteFailed'));
      }
      if (data.devices) setDevices(data.devices);
      if (data.systemVolumes) setSystemVolumes(data.systemVolumes);
      if (data.partitions) setPartitions(data.partitions);
      setNoticeBanner(t('msg.imageDeleteOk', {name}));
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : t('msg.imageDeleteError'));
    }
  };

  const handleStartTriage = async (deviceId: string) => {
    setRunningTriageId(deviceId);
    setErrorBanner(null);
    setNoticeBanner(null);
    try {
      const res = await fetch('/api/sessions', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({deviceId}),
      });
      const data = (await res.json()) as SessionDetail & {error?: string};
      if (!res.ok) {
        throw new Error(data.error ?? t('msg.triageFailed'));
      }
      setActiveSession(data);
      setWizardStage('triage');
      setActiveNav('wizard');
      await loadSessions();
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : t('msg.triageError'));
    } finally {
      setRunningTriageId(null);
      setProgressEvent(null);
    }
  };

  const handleStartLogicalAnalysis = async (acknowledgeRisk: boolean) => {
    if (!activeSession) return;
    const sessionId = activeSession.session.id;
    setAnalyzing(true);
    setErrorBanner(null);
    setNoticeBanner(null);
    attachProgressStream(sessionId);

    try {
      const res = await fetch(`/api/sessions/${encodeURIComponent(sessionId)}/analyze`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({acknowledgeRisk}),
      });
      const data = (await res.json()) as SessionDetail & {analysisWarnings?: string[]; error?: string};
      if (!res.ok) {
        throw new Error(data.error ?? t('msg.analyzeFailed'));
      }
      setActiveSession(data);
      setWizardStage('explorer');
      if (data.analysisWarnings && data.analysisWarnings.length > 0) {
        setNoticeBanner(t('msg.analyzeWarnings', {warning: data.analysisWarnings[0]}));
      }
      await loadSessions();
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : t('msg.analyzeError'));
    } finally {
      setAnalyzing(false);
      sseRef.current?.close();
      setProgressEvent(null);
    }
  };

  const handleCancelOperation = async () => {
    if (!activeSession) return;
    await fetch(`/api/sessions/${encodeURIComponent(activeSession.session.id)}/cancel`, {
      method: 'POST',
    });
    setAnalyzing(false);
    sseRef.current?.close();
    setProgressEvent(null);
    setNoticeBanner(t('msg.cancelled'));
  };

  const handleOpenSession = async (sessionId: string) => {
    setErrorBanner(null);
    try {
      const res = await fetch(`/api/sessions/${encodeURIComponent(sessionId)}`);
      const data = (await res.json()) as SessionDetail & {error?: string};
      if (!res.ok) throw new Error(data.error ?? t('msg.sessionLoadFailed'));
      setActiveSession(data);
      setActiveNav('wizard');
      if (data.session.status === 'DERIVADO_LAB' || data.labReferral) {
        setWizardStage('lab_referral');
      } else if (data.carvedFiles.length > 0 || data.session.currentLevel === 4) {
        setWizardStage('carving');
      } else if (data.diskImage) {
        setWizardStage('imaging');
      } else if (data.partitions.length > 0 || data.session.currentLevel >= 1) {
        setWizardStage('explorer');
      } else {
        setWizardStage('triage');
      }
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : t('msg.sessionOpenError'));
    }
  };

  const handleRunFastImage = async (blockSizeSectors: number) => {
    if (!activeSession) return;
    const sessionId = activeSession.session.id;
    setAnalyzing(true);
    setErrorBanner(null);
    setNoticeBanner(null);
    attachProgressStream(sessionId);
    try {
      const res = await fetch(`/api/sessions/${encodeURIComponent(sessionId)}/image-fast`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({blockSizeSectors}),
      });
      const data = (await res.json()) as SessionDetail & {error?: string};
      if (!res.ok) throw new Error(data.error ?? t('msg.fastImageFailed'));
      setActiveSession(data);
      setWizardStage('imaging');
      setNoticeBanner(
        t('msg.fastImageOk', {
          recovered: data.diskImage?.recoveredSectors ?? 0,
          total: data.diskImage?.totalSectors ?? 0,
        }),
      );
      await loadSessions();
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : t('msg.fastImageError'));
    } finally {
      setAnalyzing(false);
      sseRef.current?.close();
      setProgressEvent(null);
    }
  };

  const handleRunDeepImage = async (opts: {
    maxRetries: number;
    splitPass: boolean;
    reversePass: boolean;
  }) => {
    if (!activeSession) return;
    const sessionId = activeSession.session.id;
    setAnalyzing(true);
    setErrorBanner(null);
    setNoticeBanner(null);
    attachProgressStream(sessionId);
    try {
      const res = await fetch(`/api/sessions/${encodeURIComponent(sessionId)}/image-deep`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(opts),
      });
      const data = (await res.json()) as SessionDetail & {error?: string};
      if (!res.ok) throw new Error(data.error ?? t('msg.deepImageFailed'));
      setActiveSession(data);
      setWizardStage('imaging');
      setNoticeBanner(
        t('msg.deepImageOk', {
          recovered: data.diskImage?.recoveredSectors ?? 0,
          bad: data.diskImage?.badSectors ?? 0,
        }),
      );
      await loadSessions();
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : t('msg.deepImageError'));
    } finally {
      setAnalyzing(false);
      sseRef.current?.close();
      setProgressEvent(null);
    }
  };

  const handleRunCarving = async (opts: {
    signatures: CarvedSignatureType[];
    preferCloneImage: boolean;
  }) => {
    if (!activeSession) return;
    const sessionId = activeSession.session.id;
    setAnalyzing(true);
    setErrorBanner(null);
    setNoticeBanner(null);
    attachProgressStream(sessionId);
    try {
      const res = await fetch(`/api/sessions/${encodeURIComponent(sessionId)}/carve`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(opts),
      });
      const data = (await res.json()) as SessionDetail & {error?: string};
      if (!res.ok) throw new Error(data.error ?? t('msg.carvingFailed'));
      setActiveSession(data);
      setWizardStage('carving');
      setNoticeBanner(t('msg.carvingOk', {count: data.carvedFiles.length}));
      await loadSessions();
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : t('msg.carvingError'));
    } finally {
      setAnalyzing(false);
      sseRef.current?.close();
      setProgressEvent(null);
    }
  };

  const handleSaveLabReferral = async (payload: {
    ticketCode: string;
    targetLab: string;
    operatorNote: string;
    reason: string;
  }) => {
    if (!activeSession) return;
    const sessionId = activeSession.session.id;
    setAnalyzing(true);
    setErrorBanner(null);
    setNoticeBanner(null);
    try {
      const res = await fetch(`/api/sessions/${encodeURIComponent(sessionId)}/lab-referral`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify(payload),
      });
      const data = (await res.json()) as SessionDetail & {error?: string};
      if (!res.ok) throw new Error(data.error ?? t('msg.labFailed'));
      setActiveSession(data);
      setWizardStage('lab_referral');
      setNoticeBanner(t('msg.labOk', {ticket: payload.ticketCode}));
      await loadSessions();
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : t('msg.labError'));
    } finally {
      setAnalyzing(false);
    }
  };

  const handleRecoverFile = async (fileEntryId: number) => {
    if (!activeSession) return;
    setErrorBanner(null);
    const res = await fetch(`/api/sessions/${encodeURIComponent(activeSession.session.id)}/recover`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({fileEntryId}),
    });
    const data = (await res.json()) as {
      error?: string;
      incomplete?: boolean;
      bytesWritten?: number;
      expectedBytes?: number;
    };
    if (!res.ok) {
      setErrorBanner(data.error ?? t('msg.recoverFailed'));
      return;
    }
    const refreshed = await fetch(`/api/sessions/${encodeURIComponent(activeSession.session.id)}`);
    if (refreshed.ok) {
      setActiveSession((await refreshed.json()) as SessionDetail);
    }
    if (data.incomplete) {
      setNoticeBanner(
        t('msg.recoverPartial', {
          written: formatBytes(data.bytesWritten ?? 0),
          expected: formatBytes(data.expectedBytes ?? 0),
        }),
      );
    } else {
      setNoticeBanner(t('msg.recoverOk'));
    }
  };

  const handleRecoverBundle = async (fileEntryIds: number[]) => {
    if (!activeSession) return;
    setErrorBanner(null);
    const res = await fetch(
      `/api/sessions/${encodeURIComponent(activeSession.session.id)}/recover-bundle`,
      {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({fileEntryIds}),
      },
    );
    const data = (await res.json()) as {error?: string};
    if (!res.ok) {
      setErrorBanner(data.error ?? t('msg.bundleFailed'));
      return;
    }
    const refreshed = await fetch(`/api/sessions/${encodeURIComponent(activeSession.session.id)}`);
    if (refreshed.ok) {
      setActiveSession((await refreshed.json()) as SessionDetail);
    }
    setNoticeBanner(t('msg.bundleOk', {count: fileEntryIds.length}));
  };

  const handlePreviewFile = async (fileEntryId: number): Promise<FilePreviewData | null> => {
    if (!activeSession) return null;
    setErrorBanner(null);
    const res = await fetch(
      `/api/sessions/${encodeURIComponent(activeSession.session.id)}/files/${fileEntryId}/preview`,
    );
    const data = (await res.json()) as FilePreviewData & {error?: string};
    if (!res.ok) {
      setErrorBanner(data.error ?? t('msg.previewFailed'));
      return null;
    }
    const refreshed = await fetch(`/api/sessions/${encodeURIComponent(activeSession.session.id)}`);
    if (refreshed.ok) {
      setActiveSession((await refreshed.json()) as SessionDetail);
    }
    return data;
  };

  const handleInspectSector = async (lba: number): Promise<SectorHexDump | null> => {
    if (!activeSession) return null;
    setErrorBanner(null);
    const res = await fetch(
      `/api/sessions/${encodeURIComponent(activeSession.session.id)}/sector?lba=${lba}&count=1`,
    );
    const data = (await res.json()) as SectorHexDump & {error?: string};
    if (!res.ok) {
      setErrorBanner(data.error ?? t('msg.sectorFailed'));
      return null;
    }
    const refreshed = await fetch(`/api/sessions/${encodeURIComponent(activeSession.session.id)}`);
    if (refreshed.ok) {
      setActiveSession((await refreshed.json()) as SessionDetail);
    }
    return data;
  };

  const handleDeleteSession = async (sessionId: string) => {
    setErrorBanner(null);
    const res = await fetch(`/api/sessions/${encodeURIComponent(sessionId)}`, {method: 'DELETE'});
    if (!res.ok) {
      setErrorBanner(t('msg.sessionDeleteFailed'));
      return;
    }
    if (activeSession?.session.id === sessionId) {
      setActiveSession(null);
      setWizardStage('select_device');
    }
    await loadSessions();
    setNoticeBanner(t('msg.sessionDeleteOk', {id: sessionId}));
  };

  const handleVerifyIntegrity = async (full = false) => {
    if (!activeSession) return;
    const sessionId = activeSession.session.id;
    setErrorBanner(null);
    setNoticeBanner(null);
    if (full) {
      setVerifyingFull(true);
      attachProgressStream(sessionId);
    }
    try {
      const res = await fetch(
        `/api/sessions/${encodeURIComponent(sessionId)}/verify-integrity${full ? '?full=1' : ''}`,
        {method: 'POST'},
      );
      const data = (await res.json()) as {
        cancelled?: boolean;
        clonePresent?: boolean;
        initialSha256?: string | null;
        currentSha256?: string | null;
        sourceSha256?: string | null;
        imageSha256?: string | null;
        intact?: boolean;
        partial?: boolean;
        hashedBytes?: number;
        totalBytes?: number;
        imageBytes?: number;
        sourceBytes?: number;
        resumed?: boolean;
        error?: string;
      };
      if (!res.ok) {
        setErrorBanner(data.error ?? t('msg.verifyFailed'));
        return;
      }
      if (data.cancelled) {
        setNoticeBanner(t('msg.verifyCancelled'));
        return;
      }
      const refreshed = await fetch(`/api/sessions/${encodeURIComponent(sessionId)}`);
      if (refreshed.ok) {
        setActiveSession((await refreshed.json()) as SessionDetail);
      }
      if (full) {
        if (!data.clonePresent) {
          setErrorBanner(t('msg.cloneMissing'));
        } else if (data.intact) {
          const resumed = data.resumed ? t('msg.intactFullResumed') : '';
          setNoticeBanner(
            t('msg.intactFull', {
              size: formatBytes(data.imageBytes ?? 0),
              hash: data.imageSha256?.slice(0, 16) ?? '',
            }) + resumed,
          );
        } else {
          setErrorBanner(
            t('msg.cloneMismatch', {
              source: data.sourceSha256?.slice(0, 16) ?? '',
              image: data.imageSha256?.slice(0, 16) ?? '',
            }),
          );
        }
        return;
      }
      if (data.intact && data.partial) {
        setNoticeBanner(
          t('msg.partialIntact', {
            hashed: formatBytes(data.hashedBytes ?? 0),
            total: formatBytes(data.totalBytes ?? 0),
            hash: data.currentSha256?.slice(0, 16) ?? '',
          }),
        );
      } else if (data.intact) {
        setNoticeBanner(
          t('msg.intactFullHash', {hash: data.currentSha256?.slice(0, 16) ?? ''}),
        );
      } else if (data.partial) {
        setErrorBanner(t('msg.partialMismatch'));
      } else {
        setErrorBanner(t('msg.hashMismatch'));
      }
    } finally {
      if (full) {
        setVerifyingFull(false);
        sseRef.current?.close();
        setProgressEvent(null);
      }
    }
  };

  const handleCancelVerification = async () => {
    if (!activeSession) return;
    await fetch(
      `/api/sessions/${encodeURIComponent(activeSession.session.id)}/cancel-verification`,
      {method: 'POST'},
    );
  };

  /**
   * Etapas que cada vista puede ofrecer para moverse sin la escalera lateral.
   * La lógica pura vive en `buildStageNavItems()`, con pruebas propias.
   */
  const stageNavItems: StageNavItem[] | null = activeSession?.triage
    ? buildStageNavItems({
        stage: wizardStage,
        recommendedRoute: activeSession.triage.recommendedRoute,
        allowDirectLogicalAnalysis: activeSession.triage.allowDirectLogicalAnalysis,
        partitions: activeSession.partitions.length,
        hasImage: activeSession.diskImage != null,
        carvedFiles: activeSession.carvedFiles.length,
        hasLabReferral: activeSession.labReferral != null,
      })
    : null;

  const handleStageNavSelect = (item: StageNavItem) => {
    if (!activeSession?.triage) return;
    // Defensa en profundidad: la navegación nunca salta un bloqueo duro.
    if (!activeSession.triage.allowDirectLogicalAnalysis && item.level >= 1 && item.level <= 4) {
      return;
    }
    if (item.target === 'triage') {
      setWizardStage('triage');
      return;
    }
    if (item.level === 1) {
      if (activeSession.partitions.length > 0) {
        setWizardStage('explorer');
      } else if (!activeSession.triage.requiresExplicitRiskAck) {
        void handleStartLogicalAnalysis(false);
      } else {
        setWizardStage('triage');
        setNoticeBanner(t('notice.riskAck'));
      }
      return;
    }
    setWizardStage(item.target);
  };

  const stageNav = stageNavItems ? (
    <StageNav items={stageNavItems} onSelect={handleStageNavSelect} />
  ) : undefined;

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 text-slate-900">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:absolute focus:top-2 focus:left-2 focus:z-50 focus:px-3 focus:py-2 focus:rounded-md focus:bg-blue-600 focus:text-white focus:text-sm focus:font-medium"
      >
        {t('app.skipToContent')}
      </a>
      {/* 3-Zone Top Bar Contract */}
      <header className="bg-white border-b border-slate-200 sticky top-0 z-30">
        <div className="max-w-7xl mx-auto px-5 h-14 flex items-center justify-between gap-6">
          {/* Zone 1: Single text element wordmark */}
          <button
            type="button"
            onClick={() => setActiveNav('wizard')}
            className="inline-flex items-center gap-2 text-base font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0 text-left cursor-pointer"
          >
            <span className="grid place-items-center w-7 h-7 rounded-md bg-blue-50 border border-blue-100">
              <ShieldCheck className="w-4 h-4 text-blue-600" />
            </span>
            Zainder Recovery Pro
          </button>

          {/* Zone 2: 4 concise single-line navigation links */}
          <nav aria-label={t('nav.ariaLabel')} className="flex items-center gap-3.5 text-sm font-medium">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = activeNav === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  aria-current={active ? 'page' : undefined}
                  onClick={() => setActiveNav(item.id)}
                  className={`inline-flex items-center gap-1.5 py-1 whitespace-nowrap shrink-0 border-b-2 transition-colors cursor-pointer ${
                    active
                      ? 'border-blue-600 text-slate-900'
                      : 'border-transparent text-slate-500 hover:text-slate-900'
                  }`}
                >
                  <Icon
                    className={`w-[18px] h-[18px] transition-colors ${
                      active ? item.activeTone : item.idleTone
                    }`}
                    aria-hidden="true"
                  />
                  {t(item.labelKey)}
                </button>
              );
            })}
          </nav>

          {/* Zone 3: primary CTA + language + options */}
          <div className="flex items-center gap-2 shrink-0">
            <input
              ref={fileInputRef}
              type="file"
              accept=".img,.dd,.raw,.vhd"
              aria-label={t('app.uploadAria')}
              className="hidden"
              onChange={(e) => {
                const f = e.target.files?.[0];
                if (f) handleUploadImage(f);
                e.target.value = '';
              }}
            />
            <button
              type="button"
              disabled={uploading}
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0 disabled:opacity-50 cursor-pointer"
            >
              <Upload className="w-4 h-4 text-blue-300" />
              <span>{uploading ? t('app.uploadingShort') : t('app.uploadImage')}</span>
            </button>

            <span className="h-6 w-px bg-slate-200" aria-hidden="true" />

            <div className="relative" ref={languageRef}>
              <button
                type="button"
                ref={languageButtonRef}
                aria-haspopup="menu"
                aria-controls="language-menu"
                aria-expanded={languageOpen}
                aria-label={t('menu.languageAria', {
                  language:
                    locale === 'es'
                      ? t('menu.languageNameEs')
                      : t('menu.languageNameEn'),
                })}
                title={t('menu.languageAria', {
                  language:
                    locale === 'es'
                      ? t('menu.languageNameEs')
                      : t('menu.languageNameEn'),
                })}
                onClick={() => {
                  setOptionsOpen(false);
                  setOptionsPanel(null);
                  setLanguageOpen((open) => !open);
                }}
                className="inline-flex items-center gap-1.5 text-xs text-slate-500 hover:text-slate-800 px-1.5 py-1 rounded-md hover:bg-slate-100 border border-transparent transition-colors whitespace-nowrap cursor-pointer"
              >
                <Globe2 className="w-4 h-4 text-slate-400" aria-hidden="true" />
                <span>{t('menu.language')}</span>
                <span className="px-1.5 py-0.5 rounded bg-slate-100 text-[10px] font-semibold text-slate-600 font-mono">
                  {locale === 'es' ? 'ES' : 'EN'}
                </span>
                <ChevronDown className="w-3.5 h-3.5 text-slate-400" aria-hidden="true" />
              </button>

              {languageOpen && (
                <div
                  ref={languageMenuRef}
                  id="language-menu"
                  role="menu"
                  aria-label={t('menu.languageMenuAria')}
                  onKeyDown={(event) =>
                    handleMenuNavigation(
                      event,
                      '[role="menuitemradio"]',
                      () => setLanguageOpen(false),
                      languageButtonRef.current,
                    )
                  }
                  className="absolute right-0 mt-2 w-48 rounded-lg border border-slate-200 bg-white shadow-xl z-50 overflow-hidden py-1.5"
                >
                  <button
                    type="button"
                    role="menuitemradio"
                    tabIndex={-1}
                    aria-checked={locale === 'es'}
                    lang="es"
                    onClick={() => changeLocale('es')}
                    className="w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-slate-700 hover:bg-slate-50 focus:bg-slate-50 focus:outline-none text-left cursor-pointer"
                  >
                    <span className="flex-1">{t('menu.languageNameEs')}</span>
                    {locale === 'es' && (
                      <Check className="w-4 h-4 text-blue-600" aria-hidden="true" />
                    )}
                  </button>
                  <button
                    type="button"
                    role="menuitemradio"
                    tabIndex={-1}
                    aria-checked={locale === 'en'}
                    lang="en"
                    onClick={() => changeLocale('en')}
                    className="w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-slate-700 hover:bg-slate-50 focus:bg-slate-50 focus:outline-none text-left cursor-pointer"
                  >
                    <span className="flex-1">{t('menu.languageNameEn')}</span>
                    {locale === 'en' && (
                      <Check className="w-4 h-4 text-blue-600" aria-hidden="true" />
                    )}
                  </button>
                </div>
              )}
            </div>

            <div className="relative" ref={optionsRef}>
              <button
                type="button"
                ref={optionsButtonRef}
                aria-label={t('menu.options')}
                aria-haspopup="menu"
                aria-controls="options-menu"
                aria-expanded={optionsOpen}
                onClick={() => {
                  setLanguageOpen(false);
                  setOptionsOpen((open) => {
                    if (open) setOptionsPanel(null);
                    return !open;
                  });
                }}
                className="inline-grid place-items-center w-9 h-9 rounded-md text-slate-600 hover:bg-slate-100 border border-transparent hover:border-slate-200 transition-colors cursor-pointer"
              >
                <MoreHorizontal className="w-5 h-5" aria-hidden="true" />
              </button>

              {optionsOpen && (
                <div
                  ref={optionsMenuRef}
                  id="options-menu"
                  role={optionsPanel === null ? 'menu' : 'dialog'}
                  aria-label={t('menu.options')}
                  className="absolute right-0 mt-2 w-80 rounded-lg border border-slate-200 bg-white shadow-xl z-50 overflow-hidden"
                >
                  {optionsPanel === null ? (
                    <div
                      className="py-1.5"
                      onKeyDown={(event) =>
                        handleMenuNavigation(
                          event,
                          '[role="menuitem"]',
                          () => {
                            setOptionsOpen(false);
                            setOptionsPanel(null);
                          },
                          optionsButtonRef.current,
                        )
                      }
                    >
                      <button
                        type="button"
                        role="menuitem"
                        tabIndex={-1}
                        onClick={() => setOptionsPanel('credits')}
                        className="w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-slate-700 hover:bg-slate-50 focus:bg-slate-50 focus:outline-none text-left"
                      >
                        <Info className="w-4 h-4 text-blue-600 shrink-0" aria-hidden="true" />
                        <span className="flex-1">{t('menu.credits')}</span>
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        tabIndex={-1}
                        onClick={() => setOptionsPanel('accessibility')}
                        className="w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-slate-700 hover:bg-slate-50 focus:bg-slate-50 focus:outline-none text-left"
                      >
                        <Accessibility className="w-4 h-4 text-emerald-600 shrink-0" aria-hidden="true" />
                        <span className="flex-1">{t('menu.accessibility')}</span>
                        <ChevronRight className="w-4 h-4 text-slate-400" aria-hidden="true" />
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        tabIndex={-1}
                        onClick={() => {
                          setDonationAmount(null);
                          setOptionsPanel('donations');
                        }}
                        className="w-full flex items-center gap-2.5 px-3.5 py-2 text-sm text-slate-700 hover:bg-slate-50 focus:bg-slate-50 focus:outline-none text-left"
                      >
                        <HeartHandshake className="w-4 h-4 text-rose-500 shrink-0" aria-hidden="true" />
                        <span className="flex-1">{t('menu.donations')}</span>
                        <ChevronRight className="w-4 h-4 text-slate-400" aria-hidden="true" />
                      </button>
                    </div>
                  ) : (
                    <div>
                      <div className="flex items-center gap-2 px-2.5 py-2 border-b border-slate-100 bg-slate-50/80">
                        <button
                          type="button"
                          onClick={() => setOptionsPanel(null)}
                          aria-label={t('menu.back')}
                          className="inline-grid place-items-center w-7 h-7 rounded-md text-slate-500 hover:bg-slate-100 cursor-pointer"
                        >
                          <ChevronLeft className="w-4 h-4" aria-hidden="true" />
                        </button>
                        <span className="text-sm font-semibold text-slate-900">
                          {optionsPanel === 'credits'
                            ? t('menu.creditsTitle')
                            : optionsPanel === 'accessibility'
                              ? t('menu.accessibilityTitle')
                              : t('menu.donationsTitle')}
                        </span>
                        <button
                          type="button"
                          onClick={() => {
                            setOptionsOpen(false);
                            setOptionsPanel(null);
                            optionsButtonRef.current?.focus();
                          }}
                          aria-label={t('menu.close')}
                          className="ml-auto inline-grid place-items-center w-7 h-7 rounded-md text-slate-500 hover:bg-slate-100 cursor-pointer"
                        >
                          <X className="w-4 h-4" aria-hidden="true" />
                        </button>
                      </div>

                      {optionsPanel === 'credits' && (
                        <div className="px-4 py-3.5 space-y-3">
                          <div className="text-sm font-semibold text-slate-900">
                            Zainder Recovery Pro
                          </div>
                          <div>
                            <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-400">
                              {t('menu.creditsLicense')}
                            </div>
                            <div className="mt-0.5 text-sm font-medium text-slate-800">
                              {t('menu.creditsLicenseValue')}
                            </div>
                          </div>
                          <div>
                            <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-400">
                              {t('menu.creditsDevelopedBy')}
                            </div>
                            <a
                              href="https://zainder.com"
                              target="_blank"
                              rel="noopener noreferrer"
                              className="mt-0.5 inline-block text-sm font-medium text-blue-700 hover:underline"
                            >
                              zainder.com
                            </a>
                          </div>
                        </div>
                      )}

                      {optionsPanel === 'accessibility' && (
                        <div className="px-3.5 py-3.5 space-y-4 max-h-[65vh] overflow-y-auto">
                          <section>
                            <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                              {t('menu.theme')}
                            </div>
                            <div className="mt-1.5 grid grid-cols-2 gap-1.5">
                              <button
                                type="button"
                                aria-pressed={accessibility.theme === 'light'}
                                onClick={() =>
                                  setAccessibility((prev) => ({...prev, theme: 'light'}))
                                }
                                className={optionButtonClass(accessibility.theme === 'light')}
                              >
                                <Sun className="w-4 h-4 text-amber-500" aria-hidden="true" />
                                {t('menu.themeLight')}
                              </button>
                              <button
                                type="button"
                                aria-pressed={accessibility.theme === 'dark'}
                                onClick={() =>
                                  setAccessibility((prev) => ({...prev, theme: 'dark'}))
                                }
                                className={optionButtonClass(accessibility.theme === 'dark')}
                              >
                                <Moon className="w-4 h-4 text-violet-500" aria-hidden="true" />
                                {t('menu.themeDark')}
                              </button>
                            </div>
                          </section>

                          <section>
                            <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                              {t('menu.fontSize')}
                            </div>
                            <div className="mt-1.5 grid grid-cols-3 gap-1.5">
                              <button
                                type="button"
                                aria-pressed={accessibility.fontScale === 'normal'}
                                onClick={() =>
                                  setAccessibility((prev) => ({...prev, fontScale: 'normal'}))
                                }
                                className={optionButtonClass(accessibility.fontScale === 'normal')}
                              >
                                {t('menu.fontNormal')}
                              </button>
                              <button
                                type="button"
                                aria-pressed={accessibility.fontScale === 'large'}
                                onClick={() =>
                                  setAccessibility((prev) => ({...prev, fontScale: 'large'}))
                                }
                                className={optionButtonClass(accessibility.fontScale === 'large')}
                              >
                                {t('menu.fontLarge')}
                              </button>
                              <button
                                type="button"
                                aria-pressed={accessibility.fontScale === 'xlarge'}
                                onClick={() =>
                                  setAccessibility((prev) => ({...prev, fontScale: 'xlarge'}))
                                }
                                className={optionButtonClass(accessibility.fontScale === 'xlarge')}
                              >
                                {t('menu.fontXLarge')}
                              </button>
                            </div>
                          </section>

                          <section>
                            <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                              {t('menu.typography')}
                            </div>
                            <div className="mt-1.5 grid grid-cols-2 gap-1.5">
                              <button
                                type="button"
                                aria-pressed={!accessibility.dyslexia}
                                onClick={() =>
                                  setAccessibility((prev) => ({...prev, dyslexia: false}))
                                }
                                className={optionButtonClass(!accessibility.dyslexia)}
                              >
                                <Type className="w-3.5 h-3.5" aria-hidden="true" />
                                {t('menu.typographyStandard')}
                              </button>
                              <button
                                type="button"
                                aria-pressed={accessibility.dyslexia}
                                onClick={() =>
                                  setAccessibility((prev) => ({...prev, dyslexia: true}))
                                }
                                className={optionButtonClass(accessibility.dyslexia)}
                              >
                                <Accessibility className="w-4 h-4" aria-hidden="true" />
                                {t('menu.typographyDyslexia')}
                              </button>
                            </div>
                          </section>

                          <section>
                            <button
                              type="button"
                              role="switch"
                              aria-checked={accessibility.highContrast}
                              onClick={() =>
                                setAccessibility((prev) => ({
                                  ...prev,
                                  highContrast: !prev.highContrast,
                                }))
                              }
                              className={`w-full flex items-start gap-2.5 rounded-md border px-2.5 py-2 text-left transition-colors cursor-pointer ${
                                accessibility.highContrast
                                  ? 'bg-blue-50 border-blue-300'
                                  : 'bg-white border-slate-200 hover:bg-slate-50'
                              }`}
                            >
                              <span
                                aria-hidden="true"
                                className={`mt-0.5 grid place-items-center w-4 h-4 rounded border shrink-0 ${
                                  accessibility.highContrast
                                    ? 'bg-blue-600 border-blue-600 text-white'
                                    : 'bg-white border-slate-300 text-transparent'
                                }`}
                              >
                                <Check className="w-3 h-3" />
                              </span>
                              <span className="min-w-0">
                                <span className="flex items-center gap-1.5 text-xs font-medium text-slate-800">
                                  <Contrast className="w-3.5 h-3.5 text-blue-600" aria-hidden="true" />
                                  {t('menu.contrastHigh')}
                                </span>
                                <span className="block text-[11px] text-slate-500 mt-0.5 leading-relaxed">
                                  {t('menu.contrastHighHint')}
                                </span>
                              </span>
                            </button>
                          </section>

                          <button
                            type="button"
                            onClick={() => setAccessibility(DEFAULT_ACCESSIBILITY)}
                            className="w-full px-2.5 py-2 text-xs font-medium text-slate-600 bg-white border border-slate-200 hover:bg-slate-50 rounded-md transition-colors cursor-pointer"
                          >
                            {t('menu.resetAccessibility')}
                          </button>
                        </div>
                      )}

                      {optionsPanel === 'donations' && (
                        <div className="px-4 py-3.5 space-y-3.5 max-h-[70vh] overflow-y-auto">
                          <div className="space-y-1">
                            <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                              <Heart className="w-4 h-4 text-rose-500 shrink-0" aria-hidden="true" />
                              <span>{t('donate.subtitle')}</span>
                            </div>
                            <p className="text-xs text-slate-600 leading-relaxed">
                              {t('donate.intro')}
                            </p>
                          </div>

                          <div className="rounded-md border border-slate-200 bg-slate-50/70 p-3 space-y-1">
                            <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                              {t('donate.whyTitle')}
                            </div>
                            <p className="text-xs text-slate-600 leading-relaxed">
                              {t('donate.whyText')}
                            </p>
                          </div>

                          <section className="space-y-2">
                            <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                              {t('donate.amountTitle')}
                            </div>
                            <p className="text-xs text-slate-600 leading-relaxed">
                              {t('donate.amountText')}
                            </p>
                            <div className="grid grid-cols-3 gap-1.5">
                              {DONATION_PRESET_AMOUNTS.map((value) => (
                                <button
                                  key={value}
                                  type="button"
                                  aria-pressed={donationAmount === value}
                                  onClick={() => setDonationAmount(value)}
                                  className={`px-2 py-2 rounded-md border text-sm font-semibold transition-colors cursor-pointer ${
                                    donationAmount === value
                                      ? 'bg-blue-600 border-blue-600 text-white'
                                      : 'bg-white border-slate-200 text-slate-700 hover:bg-slate-50'
                                  }`}
                                >
                                  {value} €
                                </button>
                              ))}
                            </div>
                            <button
                              type="button"
                              aria-pressed={donationAmount === null}
                              onClick={() => setDonationAmount(null)}
                              className={`w-full px-2 py-2 rounded-md border text-xs font-semibold transition-colors cursor-pointer ${
                                donationAmount === null
                                  ? 'bg-blue-600 border-blue-600 text-white'
                                  : 'bg-white border-slate-200 text-slate-700 hover:bg-slate-50'
                              }`}
                            >
                              {t('donate.amountFree')}
                            </button>
                            <a
                              href={buildPayPalDonationUrl(donationAmount ?? undefined)}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="w-full inline-flex items-center justify-center gap-2 px-3 py-2.5 rounded-md bg-rose-600 hover:bg-rose-700 text-white text-sm font-semibold transition-colors"
                            >
                              <Heart className="w-4 h-4" aria-hidden="true" />
                              {t('donate.donateButton')}
                            </a>
                            <p className="text-[11px] text-slate-500 leading-relaxed">
                              {t('donate.secureText')}
                            </p>
                            <p className="text-[10px] text-slate-400 leading-relaxed">
                              {t('donate.privacyNote')}
                            </p>
                          </section>

                          <section className="rounded-md border border-slate-200 p-3 space-y-1.5">
                            <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500">
                              {t('donate.emailTitle')}
                            </div>
                            <p className="text-xs text-slate-600 leading-relaxed">
                              {t('donate.emailText', {email: DONATION_EMAIL})}
                            </p>
                            <a
                              href={buildDonationMailto()}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="inline-flex items-center gap-2 text-xs font-medium text-blue-700 hover:underline"
                            >
                              <Mail className="w-3.5 h-3.5" aria-hidden="true" />
                              {t('donate.emailAction', {email: DONATION_EMAIL})}
                            </a>
                          </section>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main
        id="main-content"
        tabIndex={-1}
        className="flex-1 max-w-7xl w-full mx-auto px-6 py-6 space-y-5 focus:outline-none"
      >
        {errorBanner && (
          <div
            role="alert"
            className="bg-rose-50 border border-rose-200 rounded-lg px-4 py-3 flex items-center justify-between gap-4 text-sm text-rose-900"
          >
            <span>{errorBanner}</span>
            <button
              type="button"
              onClick={() => setErrorBanner(null)}
              aria-label={t('app.closeError')}
              className="text-rose-600 hover:text-rose-900 shrink-0"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        )}

        {noticeBanner && (
          <div
            role="status"
            className="bg-blue-50 border border-blue-200 rounded-lg px-4 py-3 flex items-center justify-between gap-4 text-sm text-blue-900"
          >
            <span>{noticeBanner}</span>
            <button
              type="button"
              onClick={() => setNoticeBanner(null)}
              aria-label={t('app.closeNotice')}
              className="text-blue-600 hover:text-blue-900 shrink-0"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        )}

        {activeNav === 'wizard' && (
          <div className="space-y-5">
            {/* Operation progress, moved out of the retired right rail */}
            {(analyzing || verifyingFull) && (
              <div className="bg-white border border-slate-200 rounded-lg px-4 py-3 space-y-2">
                <div className="flex items-center justify-between gap-3 text-xs text-slate-700">
                  <span className="inline-flex items-center gap-2 font-medium">
                    <RefreshCw className="w-3.5 h-3.5 text-blue-600 animate-spin" aria-hidden="true" />
                    {verifyingFull ? t('rail.verifyFull') : t('rail.engineRunning')}
                  </span>
                  <span className="font-mono tabular-nums">
                    {progressEvent?.percent ?? (verifyingFull ? 0 : 15)}%
                  </span>
                </div>
                <div className="w-full h-1.5 bg-slate-100 rounded-full overflow-hidden">
                  <div
                    className="h-full bg-blue-600 transition-all duration-150"
                    style={{width: `${progressEvent?.percent ?? (verifyingFull ? 0 : 15)}%`}}
                  />
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <p className="text-xs text-slate-500">
                    {progressEvent?.message ??
                      (verifyingFull
                        ? t('rail.verifyMessage')
                        : t('rail.readingMessage'))}
                  </p>
                  <button
                    type="button"
                    onClick={verifyingFull ? handleCancelVerification : handleCancelOperation}
                    className="px-3 py-1.5 text-xs font-medium text-rose-700 bg-rose-50 hover:bg-rose-100 rounded-md transition-colors whitespace-nowrap"
                  >
                    {verifyingFull ? t('rail.stopVerification') : t('rail.cancelOperation')}
                  </button>
                </div>
              </div>
            )}

            {/* Main Stage Viewport */}
            <section className="min-w-0">
              {wizardStage === 'select_device' && (
                <div className="space-y-5">
                  <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-5">
                    <div>
                      <h1 className="text-xl font-semibold text-slate-900">
                        {t('select.title')}
                      </h1>
                      <p className="text-sm text-slate-600 mt-1 leading-relaxed">
                        {t('select.subtitlePrefix')}<span className="font-mono">O_RDONLY</span>{t('select.subtitleMiddle')}
                        <span className="font-mono">.img / .dd / .raw / .vhd</span>{t('select.subtitleSuffix')}
                      </p>
                    </div>

                    <div className="flex flex-wrap items-center gap-3">
                      <button
                        type="button"
                        disabled={loadingDevices}
                        onClick={() => void loadDevices('system')}
                        className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-medium text-white bg-blue-600 hover:bg-blue-700 rounded-md transition-colors whitespace-nowrap shrink-0 disabled:opacity-50 cursor-pointer"
                      >
                        <HardDrive className="w-[18px] h-[18px]" />
                        <span>{loadingDevices ? t('select.checkingSystem') : t('select.viewSystem')}</span>
                      </button>

                      <button
                        type="button"
                        disabled={uploading}
                        onClick={() => fileInputRef.current?.click()}
                        className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-medium text-slate-800 bg-white border border-slate-300 hover:bg-slate-50 rounded-md transition-colors whitespace-nowrap shrink-0 disabled:opacity-50 cursor-pointer"
                      >
                        <Upload className="w-[18px] h-[18px] text-violet-600" />
                        <span>{uploading ? t('select.loadingImage') : t('app.uploadImage')}</span>
                      </button>

                      <button
                        type="button"
                        disabled={loadingDevices}
                        onClick={() => void loadDevices('samples')}
                        className="inline-flex items-center gap-1.5 px-3.5 py-2.5 text-xs font-medium text-slate-600 bg-slate-100 hover:bg-slate-200 rounded-md transition-colors whitespace-nowrap shrink-0 disabled:opacity-50 cursor-pointer"
                      >
                        <RefreshCw className="w-4 h-4 text-slate-500" />
                        <span>{t('select.loadSamples')}</span>
                      </button>
                    </div>
                  </div>

                  {!devicesLoaded ? (
                    <div className="bg-white border border-slate-200 rounded-lg p-6 text-sm text-slate-600 space-y-2">
                      <div className="font-medium text-slate-900">{t('select.readyTitle')}</div>
                      <p>
                        {t('select.readyBodyPrefix')}
                        <strong className="text-slate-900">{t('select.readyBodyStrong')}</strong>
                        {t('select.readyBodySuffix')}
                      </p>
                    </div>
                  ) : (
                    <>
                      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
                        <div className="disk-heading-band px-6 py-4 bg-gradient-to-r from-blue-50 via-blue-50/60 to-slate-50 border-b border-blue-100 flex flex-wrap items-center justify-between gap-3">
                          <div className="flex items-center gap-3">
                            <span className="grid place-items-center w-12 h-12 rounded-xl bg-blue-600 shadow-sm shrink-0">
                              <HardDrive className="w-7 h-7 text-white" aria-hidden="true" />
                            </span>
                            <div>
                              <h2 className="text-lg font-semibold tracking-tight text-slate-900">
                                {t('select.disksHeading')}
                              </h2>
                              <p className="text-xs text-slate-600 mt-0.5">
                                {t('select.disksSubtitle')}
                              </p>
                            </div>
                          </div>
                          <div className="flex flex-wrap items-center gap-3">
                            <label className="inline-flex items-center gap-2 text-xs text-slate-600 cursor-pointer select-none">
                              <input
                                type="checkbox"
                                checked={showHidden}
                                onChange={(event) => setShowHidden(event.target.checked)}
                                className="h-3.5 w-3.5 rounded border-slate-300 text-blue-600 focus:ring-blue-500"
                              />
                              <span title={t('select.showHiddenHelp')}>{t('select.showHidden')}</span>
                            </label>
                            <button
                              type="button"
                              onClick={() => void loadDevices(devicesScope ?? 'system')}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 whitespace-nowrap shrink-0 cursor-pointer"
                            >
                              <RefreshCw className="w-3.5 h-3.5" />
                              <span>{t('select.refresh')}</span>
                            </button>
                          </div>
                        </div>

                        {loadingDevices ? (
                          <div className="p-6 text-sm text-slate-500">{t('select.enumerating')}</div>
                        ) : devices.length === 0 ? (
                          <div className="p-6 text-sm text-slate-500">
                            {t('select.nonePrefix')}<span className="font-mono">O_RDONLY</span>{t('select.noneMiddle')}
                            <span className="font-mono">.img</span>{t('select.noneSuffix')}
                          </div>
                        ) : (
                          <div className="divide-y divide-slate-100">
                            {groupDevicesByRole(devices).map((group) => {
                              const visual = DEVICE_ROLE_VISUAL[group.role];
                              const GroupIcon = visual.icon;
                              return (
                              <div key={group.role}>
                                <div className="pl-10 pr-5 py-3 bg-slate-50/80 border-b border-slate-100 flex items-center justify-between">
                                  <h3 className="inline-flex items-center gap-2.5 text-sm font-semibold text-slate-800">
                                    <span
                                      className={`grid place-items-center w-10 h-10 rounded-xl border shrink-0 ${visual.badgeClass}`}
                                    >
                                      <GroupIcon
                                        className={`w-6 h-6 ${visual.iconClass}`}
                                        aria-hidden="true"
                                      />
                                    </span>
                                    {t(DEVICE_GROUP_LABEL[group.role])}
                                  </h3>
                                  <span className="text-xs font-mono tabular-nums text-slate-400">
                                    {group.devices.length}
                                  </span>
                                </div>
                                {group.devices.map((dev) => {
                                  const expanded = expandedDeviceId === dev.deviceId;
                                  const devicePartitions = partitionsForDevice(dev, partitions, showHidden);
                                  return (
                                    <div key={dev.deviceId}>
                                      <button
                                        type="button"
                                        onClick={() => setExpandedDeviceId(expanded ? null : dev.deviceId)}
                                        aria-expanded={expanded}
                                        className="w-full text-left py-5 pl-14 pr-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4 hover:bg-slate-50/70 transition-colors cursor-pointer"
                                      >
                                        <div className="flex items-start gap-3.5 min-w-0">
                                          <span
                                            className={`grid place-items-center w-9 h-9 rounded-lg border shrink-0 ${visual.badgeClass}`}
                                          >
                                            <GroupIcon
                                              className={`w-5 h-5 ${visual.iconClass}`}
                                              aria-hidden="true"
                                            />
                                          </span>
                                          <div className="min-w-0">
                                            <div className="text-sm font-semibold text-slate-900">{dev.displayName}</div>
                                            <div className="text-xs text-slate-500 mt-0.5 flex flex-wrap items-center gap-2 font-mono tabular-nums">
                                              <span>{dev.interfaceType}</span>
                                              <span aria-hidden="true">·</span>
                                              <span>{formatBytes(dev.capacityBytes)}</span>
                                              <span aria-hidden="true">·</span>
                                              <span>{t('select.sectors', {count: dev.totalSectors, size: dev.sectorSize})}</span>
                                              <span aria-hidden="true">·</span>
                                              <span>{t('select.serial', {serial: dev.serialNumber})}</span>
                                            </div>
                                            <p className="text-sm text-slate-600 mt-1.5">{dev.description}</p>
                                          </div>
                                        </div>
                                        <span className="inline-flex items-center gap-1 text-xs font-medium text-slate-500 whitespace-nowrap shrink-0">
                                          {expanded ? t('select.collapseOptions') : t('select.expandOptions')}
                                          {expanded ? (
                                            <ChevronDown className="w-4 h-4" />
                                          ) : (
                                            <ChevronRight className="w-4 h-4" />
                                          )}
                                        </span>
                                      </button>

                                      {expanded && (
                                        <div className="pl-14 pr-5 pb-5 space-y-3">
                                          <div>
                                            <div className="text-[11px] font-semibold uppercase tracking-wide text-slate-500 mb-1.5">
                                              {t('select.partitions')}
                                            </div>
                                            {devicePartitions.length === 0 ? (
                                              <p className="text-xs text-slate-400">{t('select.noPartitions')}</p>
                                            ) : (
                                              <ul className="space-y-1">
                                                {devicePartitions.map((partition) => (
                                                  <li
                                                    key={`${partition.diskNumber}-${partition.partitionNumber}`}
                                                    className="flex items-center justify-between gap-3 text-xs bg-slate-50 border border-slate-100 rounded-md px-3 py-1.5"
                                                  >
                                                    <span className="font-mono text-slate-700 inline-flex items-center gap-1.5">
                                                      <span
                                                        aria-hidden="true"
                                                        className={`w-1.5 h-1.5 rounded-full ${
                                                          partition.isHidden
                                                            ? 'bg-slate-300'
                                                            : 'bg-emerald-500'
                                                        }`}
                                                      />
                                                      {partitionLabel(partition)}
                                                      <span className="text-slate-400"> · {partition.partitionType}</span>
                                                    </span>
                                                    <span className="font-mono tabular-nums text-slate-500">
                                                      {formatBytes(partition.sizeBytes)}
                                                    </span>
                                                  </li>
                                                ))}
                                              </ul>
                                            )}
                                          </div>
                                          <div className="flex flex-wrap items-center gap-2 pt-1">
                                            <button
                                              type="button"
                                              disabled={runningTriageId === dev.deviceId}
                                              onClick={() => handleStartTriage(dev.deviceId)}
                                              className="px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-700 rounded-md transition-colors whitespace-nowrap shrink-0 disabled:opacity-50 cursor-pointer"
                                            >
                                              {runningTriageId === dev.deviceId
                                                ? t('select.triageRunning')
                                                : t('select.runTriage')}
                                            </button>
                                            {!dev.isSampleLabImage && !dev.isSystemBlockDevice && (
                                              <button
                                                type="button"
                                                onClick={() =>
                                                  handleDeleteUploadedDevice(dev.deviceId, dev.displayName)
                                                }
                                                className="px-3 py-2 text-xs font-medium text-rose-700 bg-rose-50 hover:bg-rose-100 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                                              >
                                                {t('select.deleteImage')}
                                              </button>
                                            )}
                                            <span className="text-xs text-slate-400">{t('select.readOnlyHint')}</span>
                                          </div>
                                        </div>
                                      )}
                                    </div>
                                  );
                                })}
                              </div>
                              );
                            })}
                          </div>
                        )}
                      </div>

                      {systemVolumes.length > 0 && (showHidden || devices.length === 0) && (
                        <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
                          <div className="px-5 py-3.5 border-b border-slate-100">
                            <h2 className="text-sm font-semibold text-slate-900">
                              {t('select.volumesHeading')}
                            </h2>
                            <p className="text-xs text-slate-500 mt-0.5">
                              {t('select.volumesSubtitle')}
                            </p>
                          </div>
                          <div className="overflow-x-auto">
                            <table className="w-full text-xs text-left">
                              <thead className="bg-slate-50 border-b border-slate-200 text-slate-500">
                                <tr>
                                  <th className="py-2.5 px-5 font-medium">{t('table.mountPoint')}</th>
                                  <th className="py-2.5 px-4 font-medium">{t('table.originSystem')}</th>
                                  <th className="py-2.5 px-4 font-medium text-right">{t('table.capacity')}</th>
                                  <th className="py-2.5 px-4 font-medium text-right">{t('table.free')}</th>
                                  <th className="py-2.5 px-5 font-medium">{t('table.sectorAccess')}</th>
                                </tr>
                              </thead>
                              <tbody className="divide-y divide-slate-100">
                                {systemVolumes.map((vol) => (
                                  <tr key={vol.id} className="hover:bg-slate-50/70">
                                    <td className="py-2.5 px-5 font-mono font-medium text-slate-900">{vol.mountPoint}</td>
                                    <td className="py-2.5 px-4 font-mono text-slate-600">{vol.filesystem}</td>
                                    <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-900">
                                      {formatBytes(vol.capacityBytes)}
                                    </td>
                                    <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-700">
                                      {formatBytes(vol.availableBytes)}
                                    </td>
                                    <td className="py-2.5 px-5 text-slate-600">{vol.note}</td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        </div>
                      )}
                    </>
                  )}
                </div>
              )}

              {wizardStage === 'triage' && activeSession?.triage && activeSession.device && (
                <TriageView
                  key={activeSession.session.id}
                  device={activeSession.device}
                  triage={activeSession.triage}
                  analyzing={analyzing}
                  onStartLogicalAnalysis={handleStartLogicalAnalysis}
                  onOpenImaging={() => setWizardStage('imaging')}
                  onOpenCarving={() => setWizardStage('carving')}
                  onOpenLabReferral={() => setWizardStage('lab_referral')}
                  onChooseAnotherDevice={() => setWizardStage('select_device')}
                />
              )}

              {(wizardStage === 'explorer' ||
                wizardStage === 'imaging' ||
                wizardStage === 'carving' ||
                wizardStage === 'lab_referral') &&
                activeSession && (
                  <div className="space-y-4">
                    <div className="bg-white border border-slate-200 rounded-lg px-5 py-3 flex flex-wrap items-center justify-between gap-3">
                      <div className="text-sm flex flex-wrap items-center gap-x-2 gap-y-1">
                        <span className="font-semibold text-slate-900">{activeSession.session.deviceName}</span>
                        <span className="text-slate-400">·</span>
                        <span className="text-xs font-mono text-slate-500">{t('session.label', {id: activeSession.session.id})}</span>
                        {activeSession.session.status === 'IMAGEN_EN_PROGRESO' && (
                          <span className="text-[11px] font-semibold px-2 py-0.5 rounded-full bg-amber-100 text-amber-800">
                            {t('session.inProgress')}
                          </span>
                        )}
                        {activeSession.session.status === 'CANCELADO' && activeSession.diskImage && (
                          <span className="text-[11px] font-semibold px-2 py-0.5 rounded-full bg-rose-100 text-rose-800">
                            {t('session.cancelledResumable')}
                          </span>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          onClick={() => void handleVerifyIntegrity()}
                          className="px-3 py-1.5 text-xs font-medium text-emerald-800 bg-emerald-50 hover:bg-emerald-100 rounded-md whitespace-nowrap cursor-pointer"
                        >
                          {t('session.verifySource')}
                        </button>
                        {activeSession.diskImage && (
                          <button
                            type="button"
                            onClick={() => void handleVerifyIntegrity(true)}
                            disabled={verifyingFull || analyzing}
                            className="px-3 py-1.5 text-xs font-medium text-teal-800 bg-teal-50 hover:bg-teal-100 disabled:opacity-50 disabled:cursor-not-allowed rounded-md whitespace-nowrap cursor-pointer"
                          >
                            {verifyingFull ? t('session.verifyingClone') : t('session.verifyFull')}
                          </button>
                        )}
                        <a
                          href={withToken(`/api/sessions/${encodeURIComponent(activeSession.session.id)}/report`)}
                          download={`informe_forense_${activeSession.session.id}.txt`}
                          className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-md whitespace-nowrap"
                        >
                          {t('session.report')}
                        </a>
                        <button
                          type="button"
                          onClick={() => setWizardStage('triage')}
                          className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-md whitespace-nowrap cursor-pointer"
                        >
                          {t('session.viewLevel0')}
                        </button>
                        <button
                          type="button"
                          onClick={() => setWizardStage('select_device')}
                          className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap cursor-pointer"
                        >
                          {t('session.changeDevice')}
                        </button>
                      </div>
                    </div>

                    {wizardStage === 'explorer' && (
                      <ExplorerView
                        key={activeSession.session.id}
                        sessionId={activeSession.session.id}
                        totalSectors={
                          activeSession.device?.totalSectors ?? Math.floor(activeSession.session.capacityBytes / 512)
                        }
                        partitions={activeSession.partitions}
                        files={activeSession.files}
                        exportsList={activeSession.exports}
                        externalHexJump={externalHexJump}
                        onRecoverFile={handleRecoverFile}
                        onRecoverBundle={handleRecoverBundle}
                        onPreviewFile={handlePreviewFile}
                        onInspectSector={handleInspectSector}
                        stageNav={stageNav}
                        onDeepScanComplete={async () => {
                          const res = await fetch(
                            `/api/sessions/${encodeURIComponent(activeSession.session.id)}`,
                          );
                          if (res.ok) {
                            setActiveSession((await res.json()) as SessionDetail);
                          }
                          await loadSessions();
                          setNoticeBanner(t('notice.deepScanDone'));
                        }}
                      />
                    )}

                    {wizardStage === 'imaging' && activeSession.triage && activeSession.device && (
                      <ImagingView
                        key={activeSession.session.id}
                        device={activeSession.device}
                        triage={activeSession.triage}
                        diskImage={activeSession.diskImage}
                        integrityVerification={activeSession.integrityVerification}
                        busy={analyzing}
                        stageNav={stageNav}
                        onRunFastImage={handleRunFastImage}
                        onRunDeepImage={handleRunDeepImage}
                        onSkipToExplorer={() => {
                          if (activeSession.partitions.length > 0) {
                            setWizardStage('explorer');
                          } else {
                            void handleStartLogicalAnalysis(Boolean(activeSession.triage?.requiresExplicitRiskAck));
                          }
                        }}
                        onContinueToCarving={() => setWizardStage('carving')}
                        onGoToLabReferral={() => setWizardStage('lab_referral')}
                        onJumpToHex={(lba) => {
                          setExternalHexJump({lba, seq: Date.now()});
                          setWizardStage('explorer');
                        }}
                      />
                    )}

                    {wizardStage === 'carving' && activeSession.triage && activeSession.device && (
                      <CarvingView
                        key={activeSession.session.id}
                        sessionId={activeSession.session.id}
                        device={activeSession.device}
                        triage={activeSession.triage}
                        diskImage={activeSession.diskImage}
                        carvedFiles={activeSession.carvedFiles}
                        busy={analyzing}
                        stageNav={stageNav}
                        onRunCarving={handleRunCarving}
                        onNotify={(msg) => setNoticeBanner(msg)}
                        onError={(msg) => setErrorBanner(msg)}
                        onJumpToHex={(lba) => {
                          setExternalHexJump({lba, seq: Date.now()});
                          setWizardStage('explorer');
                        }}
                      />
                    )}

                    {wizardStage === 'lab_referral' && activeSession.triage && activeSession.device && (
                      <LabReferralView
                        key={activeSession.session.id}
                        sessionId={activeSession.session.id}
                        device={activeSession.device}
                        triage={activeSession.triage}
                        labReferral={activeSession.labReferral}
                        busy={analyzing}
                        stageNav={stageNav}
                        onSaveReferral={handleSaveLabReferral}
                      />
                    )}
                  </div>
                )}
            </section>

            <p className="flex items-center gap-1.5 text-xs text-slate-500">
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-700 shrink-0" aria-hidden="true" />
              <span>
                {t('rail.readOnlyPolicy')} · {t('rail.readOnlyPrefix')}
                <span className="font-mono">O_RDONLY</span>
                {t('rail.readOnlyMiddle')}
                <span className="font-mono">CHKDSK</span>.
              </span>
            </p>
          </div>
        )}

        {activeNav === 'sessions' && (
          <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-100 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <History className="w-4 h-4 text-slate-500" />
                <h1 className="text-base font-semibold text-slate-900">
                  {t('sessions.heading')}
                </h1>
              </div>
              <span className="text-xs font-mono tabular-nums text-slate-500">{t('sessions.count', {count: sessions.length})}</span>
            </div>

            {sessions.length === 0 ? (
              <div className="p-8 text-center text-sm text-slate-500">
                {t('sessions.empty')}
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-sm text-left">
                  <thead className="bg-slate-50 border-b border-slate-200 text-xs text-slate-500">
                    <tr>
                      <th className="py-2.5 px-5 font-medium">{t('table.session')}</th>
                      <th className="py-2.5 px-4 font-medium">{t('table.device')}</th>
                      <th className="py-2.5 px-4 font-medium">{t('table.recommendedRoute')}</th>
                      <th className="py-2.5 px-4 font-medium text-right">{t('table.level')}</th>
                      <th className="py-2.5 px-4 font-medium text-right">{t('table.filesCarving')}</th>
                      <th className="py-2.5 px-4 font-medium text-right">{t('table.imageN2N3')}</th>
                      <th className="py-2.5 px-4 font-medium">{t('table.date')}</th>
                      <th className="py-2.5 px-5 font-medium text-right">{t('table.action')}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100">
                    {sessions.map((s) => (
                      <tr key={s.id} className="hover:bg-slate-50/70">
                        <td className="py-2.5 px-5 font-mono text-xs text-slate-600">{s.id}</td>
                        <td className="py-2.5 px-4">
                          <div className="font-medium text-slate-900">{s.deviceName}</div>
                          <div className="text-xs text-slate-500 font-mono tabular-nums">
                            {s.interfaceType} · {formatBytes(s.capacityBytes)}
                          </div>
                        </td>
                        <td className="py-2.5 px-4 text-xs text-slate-700">{routeLabel(s.recommendedRoute)}</td>
                        <td className="py-2.5 px-4 font-mono tabular-nums text-right">N{s.currentLevel}</td>
                        <td className="py-2.5 px-4 font-mono tabular-nums text-right">
                          {s.filesFound} (<span className="text-amber-700">{s.deletedFilesFound}B</span>) /{' '}
                          <span className="text-blue-700">{s.carvedFilesFound ?? 0}C</span>
                        </td>
                        <td className="py-2.5 px-4 font-mono tabular-nums text-right">
                          {s.imageRecoveredPct !== undefined ? `${s.imageRecoveredPct}%` : '—'}
                        </td>
                        <td className="py-2.5 px-4 font-mono tabular-nums text-xs text-slate-500">
                          {formatIsoShort(s.createdAt)}
                        </td>
                        <td className="py-2.5 px-5 text-right">
                          <div className="inline-flex items-center gap-3">
                            <button
                              type="button"
                              onClick={() => handleOpenSession(s.id)}
                              className="text-xs font-medium text-blue-600 hover:text-blue-800 whitespace-nowrap cursor-pointer"
                            >
                              {t('sessions.open')}
                            </button>
                            <button
                              type="button"
                              onClick={() => handleDeleteSession(s.id)}
                              className="text-xs font-medium text-rose-600 hover:text-rose-800 whitespace-nowrap cursor-pointer"
                            >
                              {t('sessions.delete')}
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {activeNav === 'audit' && (
          <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-5 py-4 border-b border-slate-100 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h1 className="text-base font-semibold text-slate-900">
                  {t('audit.heading')}
                </h1>
                <p className="text-xs text-slate-500 mt-0.5">
                  {activeSession
                    ? t('audit.activeSession', {
                        id: activeSession.session.id,
                        name: activeSession.session.deviceName,
                      })
                    : t('audit.selectSession')}
                </p>
              </div>
              {activeSession && (
                <div className="flex flex-wrap items-center gap-3">
                  <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md">
                    <button
                      type="button"
                      onClick={() => setAuditFilter('all')}
                      className={`px-2.5 py-1 text-xs font-medium rounded transition-colors ${
                        auditFilter === 'all' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                      }`}
                    >
                      {t('audit.filterAll')}
                    </button>
                    <button
                      type="button"
                      onClick={() => setAuditFilter('alerts')}
                      className={`px-2.5 py-1 text-xs font-medium rounded transition-colors ${
                        auditFilter === 'alerts'
                          ? 'bg-white text-slate-900 shadow-xs'
                          : 'text-slate-600 hover:text-slate-900'
                      }`}
                    >
                      {t('audit.filterAlerts')}
                    </button>
                  </div>
                  <input
                    type="text"
                    value={auditQuery}
                    onChange={(e) => setAuditQuery(e.target.value)}
                    aria-label={t('audit.filterAria')}
                    placeholder={t('audit.filterPlaceholder')}
                    className="px-2.5 py-1.5 text-xs border border-slate-300 rounded-md bg-white text-slate-900 w-44"
                  />
                  <span className="text-xs font-mono tabular-nums text-slate-500">
                    {t('audit.events', {count: activeSession.auditLogs.length})}
                  </span>
                  <a
                    href={withToken(`/api/sessions/${encodeURIComponent(activeSession.session.id)}/report`)}
                    download={`informe_forense_${activeSession.session.id}.txt`}
                    className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-md whitespace-nowrap"
                  >
                    {t('audit.export')}
                  </a>
                </div>
              )}
            </div>

            {!activeSession || activeSession.auditLogs.length === 0 ? (
              <div className="p-8 text-center text-sm text-slate-500">
                {t('audit.empty')}
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left">
                  <thead className="bg-slate-50 border-b border-slate-200 text-slate-500">
                    <tr>
                      <th className="py-2.5 px-5 font-medium">{t('table.utc')}</th>
                      <th className="py-2.5 px-4 font-medium">{t('table.level')}</th>
                      <th className="py-2.5 px-4 font-medium">{t('table.operation')}</th>
                      <th className="py-2.5 px-4 font-medium text-right">{t('table.lba')}</th>
                      <th className="py-2.5 px-4 font-medium text-right">{t('table.bytes')}</th>
                      <th className="py-2.5 px-4 font-medium">{t('table.status')}</th>
                      <th className="py-2.5 px-5 font-medium">{t('table.detail')}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 font-mono tabular-nums">
                    {activeSession.auditLogs
                      .filter((log) => {
                        if (auditFilter === 'alerts' && log.status === 'OK') return false;
                        const q = auditQuery.trim().toLowerCase();
                        if (q && !log.operation.toLowerCase().includes(q) && !log.detail.toLowerCase().includes(q)) {
                          return false;
                        }
                        return true;
                      })
                      .map((log, idx) => (
                      <tr key={log.id ?? idx} className="hover:bg-slate-50/70">
                        <td className="py-2 px-5 text-slate-500 whitespace-nowrap">
                          {formatIsoShort(log.timestamp)}
                        </td>
                        <td className="py-2 px-4 text-slate-700">N{log.level}</td>
                        <td className="py-2 px-4 text-slate-900 font-medium">{log.operation}</td>
                        <td className="py-2 px-4 text-right text-slate-700">
                          {activeSession.session.currentLevel >= 1 && log.offsetLba >= 0 ? (
                            <button
                              type="button"
                              onClick={() => {
                                setExternalHexJump({lba: log.offsetLba, seq: Date.now()});
                                setActiveNav('wizard');
                                setWizardStage('explorer');
                              }}
                              className="text-blue-600 hover:underline font-mono tabular-nums"
                              title={t('audit.inspectLba')}
                            >
                              {log.offsetLba}
                            </button>
                          ) : (
                            log.offsetLba
                          )}
                        </td>
                        <td className="py-2 px-4 text-right text-slate-700">{log.lengthBytes}</td>
                        <td className="py-2 px-4">
                          <span
                            className={
                              log.status === 'BLOCKED' || log.status === 'ERROR'
                                ? 'text-rose-700 font-semibold'
                                : log.status === 'WARN'
                                  ? 'text-amber-700 font-semibold'
                                  : 'text-emerald-700'
                            }
                          >
                            {log.status}
                          </span>
                        </td>
                        <td className="py-2 px-5 font-sans text-slate-600">{log.detail}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {activeNav === 'architecture' && <ArchitectureView />}
      </main>
    </div>
  );
}
