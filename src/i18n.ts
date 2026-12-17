//! Selección de idioma y resolución de textos de la interfaz.
//!
//! Los catálogos (`i18n.es.ts` e `i18n.en.ts`) comparten las claves tipadas
//! desde el español (`MessageKey`), de modo que un `t()` con una clave
//! inexistente o una traducción incompleta falla en `tsc` en vez de mostrar un
//! texto en blanco en tiempo de ejecución.
//!
//! Los mensajes que llegan del motor Rust (errores, progreso, auditoría) siguen
//! en español y no forman parte de este catálogo: son datos, no *chrome* de la
//! interfaz.

import {en} from './i18n.en.ts';
import {es} from './i18n.es.ts';

export type Locale = 'es' | 'en';

export type MessageKey = keyof typeof es;

export const LOCALES: readonly Locale[] = ['es', 'en'];

const catalogs: Record<Locale, Record<MessageKey, string>> = {es, en};

const STORAGE_KEY = 'zainder.locale';

/**
 * Idioma inicial: la preferencia guardada o, si no existe, el idioma del
 * sistema (cualquier variante de inglés cae en `en`; el resto, en `es`).
 */
function detectLocale(): Locale {
  if (typeof window === 'undefined') return 'es';
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === 'es' || saved === 'en') return saved;
  } catch {
    // Sin almacenamiento disponible: se decide por el idioma del sistema.
  }
  return window.navigator.language.toLowerCase().startsWith('en') ? 'en' : 'es';
}

let currentLocale: Locale = detectLocale();

/** Devuelve el idioma activo. */
export function getLocale(): Locale {
  return currentLocale;
}

/**
 * Cambia el idioma activo y lo persiste en `localStorage`. El llamador debe
 * provocar un re-render (por ejemplo, actualizando un estado de React) para
 * que los componentes vuelvan a resolver sus textos.
 */
export function setLocale(locale: Locale): void {
  currentLocale = locale;
  try {
    window.localStorage.setItem(STORAGE_KEY, locale);
  } catch {
    // Sin almacenamiento disponible: el idioma dura solo la sesión.
  }
}

/**
 * Devuelve el texto de `key` en el idioma activo, sustituyendo los parámetros
 * con la forma `{nombre}`. Si falta un parámetro se deja el marcador visible
 * para detectarlo durante las pruebas en vez de mostrar `undefined`.
 */
export function t(
  key: MessageKey,
  params?: Record<string, string | number>,
): string {
  const template = catalogs[currentLocale][key] ?? catalogs.es[key] ?? key;
  if (!params) return template;
  return template.replace(/\{(\w+)\}/g, (match, name: string) => {
    const value = params[name];
    return value === undefined ? match : String(value);
  });
}
