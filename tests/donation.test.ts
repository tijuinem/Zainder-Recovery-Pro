import assert from 'node:assert/strict';
import test from 'node:test';
import {
  DONATION_EMAIL,
  DONATION_PRESET_AMOUNTS,
  buildDonationMailto,
  buildPayPalDonationUrl,
} from '../src/donation.ts';

test('PayPal usa el email público y euros, con importe libre si no se indica cantidad', () => {
  const url = new URL(buildPayPalDonationUrl());
  assert.equal(url.origin + url.pathname, 'https://www.paypal.com/cgi-bin/webscr');
  assert.equal(url.searchParams.get('cmd'), '_xclick');
  assert.equal(url.searchParams.get('business'), DONATION_EMAIL);
  assert.equal(url.searchParams.get('currency_code'), 'EUR');
  assert.equal(url.searchParams.get('item_name'), 'Zainder Recovery Pro');
  assert.equal(url.searchParams.get('amount'), null);
  assert.deepEqual([...DONATION_PRESET_AMOUNTS], [5, 10, 20]);
});

test('PayPal fija el importe sugerido con dos decimales', () => {
  const url = new URL(buildPayPalDonationUrl(20));
  assert.equal(url.searchParams.get('amount'), '20.00');
});

test('el email de donación y colaboración es accesible por mailto', () => {
  assert.equal(DONATION_EMAIL, 'zainder@zainder.com');
  assert.equal(buildDonationMailto(), 'mailto:zainder@zainder.com');
});
