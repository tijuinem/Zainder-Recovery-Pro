//! Persistencia de las preferencias de interfaz (idioma y accesibilidad).
//!
//! La WebView se carga desde `http://127.0.0.1:<puerto aleatorio>`, así que
//! cada arranque estrena origen y `localStorage` no sobrevive entre reinicios.
//! Estas preferencias se guardan en el proceso local (`data/preferences.json`)
//! y se recuperan al montar la aplicación. `localStorage` se conserva como
//! caché rápida para el primer render.

import type {Locale} from './i18n.ts';

export type ThemeMode = 'light' | 'dark';
export type FontScale = 'normal' | 'large' | 'xlarge';

export interface AccessibilitySettings {
  theme: ThemeMode;
  fontScale: FontScale;
  dyslexia: boolean;
  highContrast: boolean;
}

export interface StoredPreferences {
  locale?: Locale;
  accessibility?: AccessibilitySettings;
}

export const DEFAULT_ACCESSIBILITY: AccessibilitySettings = {
  theme: 'light',
  fontScale: 'normal',
  dyslexia: false,
  highContrast: false,
};

/** Valida y normaliza un objeto de accesibilidad recibido del proceso local. */
function normalizeAccessibility(input: unknown): AccessibilitySettings | undefined {
  if (typeof input !== 'object' || input === null || Array.isArray(input)) return undefined;
  const saved = input as Partial<Record<keyof AccessibilitySettings, unknown>>;
  return {
    theme: saved.theme === 'dark' ? 'dark' : 'light',
    fontScale:
      saved.fontScale === 'large' || saved.fontScale === 'xlarge'
        ? saved.fontScale
        : 'normal',
    dyslexia: saved.dyslexia === true,
    highContrast: saved.highContrast === true,
  };
}

/** Valida y normaliza el documento completo de preferencias. */
function normalizePreferences(input: unknown): StoredPreferences | null {
  if (typeof input !== 'object' || input === null || Array.isArray(input)) return null;
  const raw = input as {locale?: unknown; accessibility?: unknown};
  const result: StoredPreferences = {};
  if (raw.locale === 'es' || raw.locale === 'en') result.locale = raw.locale;
  if (raw.accessibility !== undefined) {
    const accessibility = normalizeAccessibility(raw.accessibility);
    if (accessibility) result.accessibility = accessibility;
  }
  return result;
}

/**
 * Recupera las preferencias guardadas en el proceso local. Devuelve `null` si
 * el servicio no responde o el documento no es válido; el llamador conserva
 * entonces los valores por defecto.
 */
export async function fetchStoredPreferences(): Promise<StoredPreferences | null> {
  try {
    const res = await fetch('/api/preferences');
    if (!res.ok) return null;
    return normalizePreferences(await res.json());
  } catch {
    return null;
  }
}

/** Guarda las preferencias en el proceso local. Devuelve si tuvo éxito. */
export async function saveStoredPreferences(prefs: StoredPreferences): Promise<boolean> {
  try {
    const res = await fetch('/api/preferences', {
      method: 'PUT',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(prefs),
    });
    return res.ok;
  } catch {
    return false;
  }
}
