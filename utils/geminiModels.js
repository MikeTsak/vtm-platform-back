// utils/geminiModels.js
//
// The Gemini models every AI feature tries, in order (Giannakis, the Rule Master, the chat
// catch-up, the snow market's newspaper): the next one is tried when a model is busy (503) or
// failing. Free-tier models only (the user's API key is on the Free tier; gemini-4-carbon and
// gemini-4-neon answer 429 there). Checked 2026-12-21 against aistudio.google.com/docs/models
// and a live generateContent probe: helium answered every time, hydrogen and 3.8-flash were
// often busy, 3.6-flash slow. Old ids (gemini-3.5-flash, gemini-3-flash-preview, the -latest
// aliases) are gone from the list: Google reroutes or retires them.
const GEMINI_MODELS = [
  'gemini-helium',
  'gemini-4-hydrogen',
  'gemini-3.8-flash',
  'gemini-3.6-flash',
  'gemini-3.5-flash-lite',
];

// These models think before they answer, and the thinking counts against maxOutputTokens
// (helium spent ~630 tokens thinking for a 40-token reply): a caller's limit is for the answer,
// so this much is added on top, or a short limit comes back empty.
const THINKING_TOKENS = 2048;

module.exports = { GEMINI_MODELS, THINKING_TOKENS };
