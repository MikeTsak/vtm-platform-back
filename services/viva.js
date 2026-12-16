// services/viva.js
//
// Viva Smart Checkout client (hosted payment page). Demo by default: it only
// goes live with VIVA_ENV=live, so a missing variable can never charge a card.
//
//   VIVA_CLIENT_ID / VIVA_CLIENT_SECRET   OAuth2 credentials of the Smart Checkout app
//   VIVA_SOURCE_CODE                      the payment source (its success/failure URLs are set in the Viva dashboard)
//   VIVA_MERCHANT_ID / VIVA_API_KEY       Basic auth, used only for the webhook verification key
//
// The browser redirect is never proof of payment: callers confirm a payment
// with getTransaction() (server to server), see services/tickets.js.
const axios = require('axios');
const { HOLD_MINUTES } = require('./tickets');

const HOSTS = {
  demo: { api: 'https://demo-api.vivapayments.com', accounts: 'https://demo-accounts.vivapayments.com', web: 'https://demo.vivapayments.com' },
  live: { api: 'https://api.vivapayments.com', accounts: 'https://accounts.vivapayments.com', web: 'https://www.vivapayments.com' },
};
const env = () => (String(process.env.VIVA_ENV || '').toLowerCase() === 'live' ? 'live' : 'demo');
const hosts = () => HOSTS[env()];
const TIMEOUT = 15000;

// Local testing without a card: VIVA_MOCK=1 (never honoured in production). The "payment page" is the shop's own
// /return URL carrying a fake transaction id, and getTransaction() vouches for it. Everything else (holds,
// confirmation, tickets, email) runs the real code.
const MOCK = () => process.env.VIVA_MOCK === '1' && String(process.env.NODE_ENV || '').toLowerCase() !== 'production';
const mockOrders = new Map(); // orderCode -> amount in cents

function configured() {
  if (MOCK()) return true;
  return !!(process.env.VIVA_CLIENT_ID && process.env.VIVA_CLIENT_SECRET && process.env.VIVA_SOURCE_CODE);
}

let tokenCache = { value: null, until: 0, env: null };
async function getToken() {
  if (tokenCache.value && tokenCache.env === env() && Date.now() < tokenCache.until) return tokenCache.value;
  const { data } = await axios.post(`${hosts().accounts}/connect/token`, 'grant_type=client_credentials', {
    auth: { username: process.env.VIVA_CLIENT_ID, password: process.env.VIVA_CLIENT_SECRET },
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    timeout: TIMEOUT,
  });
  tokenCache = { value: data.access_token, until: Date.now() + Math.max(30, (data.expires_in || 3600) - 60) * 1000, env: env() };
  return tokenCache.value;
}

const authed = async () => ({ headers: { Authorization: `Bearer ${await getToken()}` }, timeout: TIMEOUT });

// -> orderCode (string; 16 digits, kept as a string so it never loses precision)
async function createPaymentOrder({ amountCents, email, fullName, phone, lang, customerTrns, merchantTrns }) {
  if (MOCK()) { const code = String(Date.now()) + String(Math.floor(Math.random() * 1000)).padStart(3, '0'); mockOrders.set(code, amountCents); return code; }
  const { data } = await axios.post(`${hosts().api}/checkout/v2/orders`, {
    amount: amountCents,
    customerTrns,
    customer: { email, fullName, phone: phone || undefined, countryCode: 'GR', requestLang: lang === 'en' ? 'en-GB' : 'el-GR' },
    sourceCode: process.env.VIVA_SOURCE_CODE,
    merchantTrns,
    paymentTimeout: HOLD_MINUTES * 60, // never let a payment land after the seats were released
  }, await authed());
  if (!data?.orderCode) throw new Error('Viva returned no orderCode');
  return String(data.orderCode);
}

const checkoutUrl = (orderCode) => MOCK()
  ? `${(process.env.TICKETS_DEV_URL || 'http://localhost:3003').replace(/\/$/, '')}/return?t=MOCK-${orderCode}&s=${orderCode}`
  : `${hosts().web}/web/checkout?ref=${encodeURIComponent(orderCode)}`;

// The transaction as Viva itself reports it: { statusId, orderCode, amount (euros), ... }
async function getTransaction(transactionId) {
  if (MOCK() && String(transactionId).startsWith('MOCK-')) {
    const code = String(transactionId).slice(5);
    if (!mockOrders.has(code)) return { statusId: 'E' };
    return { statusId: 'F', orderCode: code, amount: mockOrders.get(code) / 100 };
  }
  const { data } = await axios.get(`${hosts().api}/checkout/v2/transactions/${encodeURIComponent(transactionId)}`, await authed());
  return data;
}

// Viva verifies a webhook URL by GETting it and expecting { Key } back, where Key
// is what this endpoint hands out for the merchant's own credentials.
let keyCache = null;
async function getWebhookKey() {
  if (keyCache && keyCache.env === env()) return keyCache.key;
  const { data } = await axios.get(`${hosts().web}/api/messages/config/token`, {
    auth: { username: process.env.VIVA_MERCHANT_ID, password: process.env.VIVA_API_KEY },
    timeout: TIMEOUT,
  });
  keyCache = { env: env(), key: data.Key };
  return keyCache.key;
}

module.exports = { mock: MOCK, configured, createPaymentOrder, checkoutUrl, getTransaction, getWebhookKey, env };
