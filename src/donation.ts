/**
 * Enlaces de donación y colaboración de Zainder Recovery Pro.
 *
 * El flujo de PayPal se adapta del usado en SuperAging: en una cuenta Business
 * el enlace clásico `_xclick` funciona sin API ni claves y permite dejar que el
 * donante escriba el importe cuando no se elige una cantidad sugerida.
 */

export const DONATION_EMAIL = 'zainder@zainder.com';

/** Importes sugeridos (€). El donante siempre puede elegir «Otra cantidad». */
export const DONATION_PRESET_AMOUNTS = [5, 10, 20] as const;

/** Construye la URL de pago de PayPal para el email público de la cuenta. */
export function buildPayPalDonationUrl(amount?: number): string {
  const params = new URLSearchParams({
    cmd: '_xclick',
    business: DONATION_EMAIL,
    item_name: 'Zainder Recovery Pro',
    currency_code: 'EUR',
    no_shipping: '1',
    no_note: '1',
  });
  if (amount !== undefined) {
    params.set('amount', amount.toFixed(2));
  }
  return `https://www.paypal.com/cgi-bin/webscr?${params.toString()}`;
}

/** Enlace mailto para donar o colaborar hablando directamente por email. */
export function buildDonationMailto(): string {
  return `mailto:${DONATION_EMAIL}`;
}
