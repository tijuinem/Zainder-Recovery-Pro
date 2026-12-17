// El servidor local exige un token efímero en toda petición /api/*. El script
// de arranque de Tauri lo inyecta y expone `__zainderWithToken`; esta función
// permite añadirlo a URLs que no pueden llevar cabeceras personalizadas
// (descargas por navegación, `src` de imágenes y `EventSource`).
declare global {
  interface Window {
    __ZAINDER_TOKEN__?: string;
    __zainderWithToken?: (url: string) => string;
  }
}

export function withToken(url: string): string {
  if (!url) return url;
  if (window.__zainderWithToken) return window.__zainderWithToken(url);
  // Segundo intento: si el helper no llegó a definirse pero el token sí está
  // presente, se añade el token como query (descargas, imágenes y SSE).
  const token = window.__ZAINDER_TOKEN__;
  if (!token || url.indexOf('/api/') === -1 || url.indexOf('token=') !== -1) return url;
  return url + (url.indexOf('?') === -1 ? '?' : '&') + 'token=' + encodeURIComponent(token);
}
