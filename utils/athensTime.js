// utils/athensTime.js
//
// Europe/Athens wall-clock formatting, pulled out of routes/activity.js and
// routes/comms.js where it was defined twice (byte-for-byte, in one case).

// Built once and shared: constructing an Intl.DateTimeFormat costs ~75 us plus memory outside the
// JS heap, and /api/activity/stats formats one date per session ever recorded.
const athens = (locale, options) => new Intl.DateTimeFormat(locale, { timeZone: 'Europe/Athens', ...options });
const HOUR = athens('en-GB', { hour: '2-digit', hour12: false });
const ISO_DATE = athens('en-CA', { year: 'numeric', month: '2-digit', day: '2-digit' });
const DAY_NAME = athens('en-GB', { weekday: 'long' });
const EU_DATE = athens('en-GB', { day: '2-digit', month: '2-digit', year: 'numeric' });

function getAthensHour(dateInput) {
  const d = new Date(dateInput);
  if (isNaN(d.getTime())) return 0;
  const hourStr = HOUR.format(d);
  const h = parseInt(hourStr, 10);
  return isNaN(h) ? 0 : h;
}

function getAthensDate(dateInput) {
  const d = new Date(dateInput);
  if (isNaN(d.getTime())) return '';
  return ISO_DATE.format(d);
}

function getAthensDayName(dateInput) {
  const d = new Date(dateInput);
  if (isNaN(d.getTime())) return '';
  return DAY_NAME.format(d);
}

function getAthensEuDate(dateInput) {
  const d = new Date(dateInput);
  if (isNaN(d.getTime())) return '';
  const parts = EU_DATE.formatToParts(d);
  const day = parts.find(p => p.type === 'day')?.value;
  const month = parts.find(p => p.type === 'month')?.value;
  const year = parts.find(p => p.type === 'year')?.value;
  return `${day}/${month}/${year}`;
}

module.exports = { getAthensHour, getAthensDate, getAthensDayName, getAthensEuDate };
