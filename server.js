const express = require('express');
const multer = require('multer');
const crypto = require('crypto');
const dns = require('dns');
const bcrypt = require('bcryptjs');
const { Pool } = require('pg');
const aws4 = require('aws4');
const sharp = require('sharp');
const nodemailer = require('nodemailer');
const XLSX = require('xlsx');

dns.setDefaultResultOrder('ipv4first');

const app = express();
app.set('trust proxy', true);
const upload = multer({ storage: multer.memoryStorage(), limits: { fileSize: 15 * 1024 * 1024, fieldSize: 5 * 1024 * 1024 } });

app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Access-Control-Expose-Headers', 'X-Furniture-List, X-Style-Key, X-Matched-Items, X-Used-Items');
  // Базовые заголовки безопасности (без доп. npm-пакетов, чтобы не трогать package.json).
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  if (req.method === 'OPTIONS') { res.sendStatus(200); return; }
  next();
});

// Простое ограничение числа попыток в памяти процесса: защита от перебора кода
// подтверждения/пароля и от брутфорса логина. Не требует новых npm-пакетов.
// Если на Render несколько процессов сразу — лимит считается per-процесс, этого
// достаточно как первой защиты; для строгого лимита на всех процессах нужна БД/Redis.
const rateBuckets = new Map();
function rateLimited(key, max, windowMs) {
  const now = Date.now();
  const bucket = rateBuckets.get(key);
  if (!bucket || now > bucket.resetAt) {
    rateBuckets.set(key, { count: 1, resetAt: now + windowMs });
    return false;
  }
  bucket.count += 1;
  return bucket.count > max;
}
setInterval(() => {
  const now = Date.now();
  for (const [key, bucket] of rateBuckets) if (now > bucket.resetAt) rateBuckets.delete(key);
}, 10 * 60 * 1000).unref();

// name — имя эндпоинта (отдельный счётчик на каждый), max — сколько попыток разрешено
// за windowMs миллисекунд на один IP. При превышении — 429 Too Many Requests.
function authRateLimit(name, max, windowMs) {
  return (req, res, next) => {
    const key = name + ':' + (req.ip || req.socket.remoteAddress || 'unknown');
    if (rateLimited(key, max, windowMs)) {
      res.status(429).json({ error: 'too_many_attempts' });
      return;
    }
    next();
  };
}

const OAUTH_URL = 'https://ngw.devices.sberbank.ru:9443/api/v2/oauth';
const API_BASE = 'https://gigachat.devices.sberbank.ru/api/v1';
const AUTH_KEY = process.env.GIGACHAT_AUTH_KEY;

// Gemini больше не вызывается отсюда напрямую — этот сервер в России, а Google может
// не принимать запросы с российских IP. Вместо этого запрос уходит на отдельный
// маленький relay-сервис (gemini-relay/server.js), который остаётся на Render и видит
// только уже обезличенные данные (фото без EXIF и без людей/документов, текстовый
// промпт) — ни email, ни ID пользователя, ни IP туда не передаются.
const GEMINI_RELAY_URL = process.env.GEMINI_RELAY_URL;
const RELAY_SHARED_SECRET = process.env.RELAY_SHARED_SECRET;

async function callRelay(path, body) {
  if (!GEMINI_RELAY_URL) throw new Error('GEMINI_RELAY_URL is not set on the server');
  const resp = await fetch(GEMINI_RELAY_URL + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Relay-Secret': RELAY_SHARED_SECRET },
    body: JSON.stringify(body)
  });
  const text = await resp.text();
  if (!resp.ok) throw new Error('relay ' + path + ' ' + resp.status + ': ' + text.slice(0, 500));
  return JSON.parse(text);
}

// Включается переменной окружения PAUSE_GOOGLE_GENERATION=true — временно
// отключает отправку фото в Google Gemini (например, на 10 рабочих дней после подачи
// уведомления о трансграничной передаче в РКН), не трогая остальной сайт/регистрацию.
const PAUSE_GOOGLE_GENERATION = process.env.PAUSE_GOOGLE_GENERATION === 'true';

// ===================================================================
// Приём оплаты (ЮKassa) — платные тарифы и докупка генераций.
// ===================================================================
const YOOKASSA_SHOP_ID = process.env.YOOKASSA_SHOP_ID;
const YOOKASSA_SECRET_KEY = process.env.YOOKASSA_SECRET_KEY;
const YOOKASSA_API = 'https://api.yookassa.ru/v3';
const YOOKASSA_RETURN_URL = process.env.YOOKASSA_RETURN_URL || 'https://room-factory.ru/?payment=done';
// Пока ЮKassa не подтвердит рекуррентные платежи для магазина, запрос с save_payment_method
// будет отклонён целиком (403 forbidden) — поэтому по умолчанию не сохраняем способ оплаты,
// подписка оформляется обычным разовым платежом без автопродления. Когда ЮKassa подтвердит
// рекуррентные платежи — поставить в Render YOOKASSA_RECURRING_ENABLED=true, без изменения кода.
const YOOKASSA_RECURRING_ENABLED = process.env.YOOKASSA_RECURRING_ENABLED === 'true';

const TARIFF_PLANS = {
  start: { amount: 299, generations: 10, label: 'Start' },
  plus: { amount: 499, generations: 20, label: 'Plus' },
  pro: { amount: 999, generations: 50, label: 'Pro' }
};
const TOPUP_PLANS = {
  topup1: { amount: 45, generations: 1, label: 'Докупка 1 генерации' },
  topup: { amount: 349, generations: 10, label: 'Докупка генераций' }
};

// Промокоды: КОД (заглавными) → скидка в процентах. Цена округляется до целых рублей.
// Скидка действует на тот платёж, при котором введён код; автопродление идёт по полной цене.
const PROMO_CODES = { 'ШМИТКОШИ': 5, 'SHMITKOSHI': 5 };
function normalizePromo(raw) { return String(raw || '').trim().toUpperCase().slice(0, 40); }
function promoPercent(code) { return Object.prototype.hasOwnProperty.call(PROMO_CODES, code) ? PROMO_CODES[code] : 0; }

// Кассовый чек (обязателен по 54-ФЗ) — отправляется покупателю на email через фискализацию ЮKassa.
// vat_code: 1 — "без НДС" (УСН у ИП). Если в будущем появится НДС — поменять здесь.
function buildReceipt(email, plan) {
  return {
    customer: { email },
    items: [{
      description: ('Room Factory — ' + plan.label).slice(0, 128),
      quantity: '1.00',
      amount: { value: plan.amount.toFixed(2), currency: 'RUB' },
      vat_code: 1,
      payment_mode: 'full_payment',
      payment_subject: 'service'
    }]
  };
}

function yookassaAuthHeader() {
  return 'Basic ' + Buffer.from(YOOKASSA_SHOP_ID + ':' + YOOKASSA_SECRET_KEY).toString('base64');
}

async function yookassaRequest(method, path, body, idempotenceKey) {
  if (!YOOKASSA_SHOP_ID || !YOOKASSA_SECRET_KEY) throw new Error('ЮKassa не настроена на сервере (нет YOOKASSA_SHOP_ID/YOOKASSA_SECRET_KEY)');
  const headers = { 'Authorization': yookassaAuthHeader(), 'Content-Type': 'application/json' };
  if (idempotenceKey) headers['Idempotence-Key'] = idempotenceKey;
  const resp = await fetch(YOOKASSA_API + path, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const text = await resp.text();
  let data = null;
  try { data = JSON.parse(text); } catch (e) {}
  if (!resp.ok) throw new Error('YooKassa ' + method + ' ' + path + ' ' + resp.status + ': ' + text);
  return data;
}

// Лимит бесплатных генераций: GEN_LIMIT_TOTAL за всё время на аккаунт (счётчик в БД, users.generations_used).
// Для гостей без входа — тот же лимит на IP (в памяти сервера, сбрасывается при перезапуске).
// DAILY_LIMIT_GLOBAL — только защита бюджета: общий потолок генераций в сутки.
const GEN_LIMIT_TOTAL = parseInt(process.env.GEN_LIMIT_TOTAL || '1', 10);
const DAILY_LIMIT_GLOBAL = parseInt(process.env.DAILY_LIMIT_GLOBAL || '300', 10);
// UNLIMITED_EMAILS — почты через запятую (в Render), у которых нет лимита на аккаунт (владелец, тестирование).
const UNLIMITED_EMAILS = (process.env.UNLIMITED_EMAILS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
let usageDay = '';
let usageGlobal = 0;

function moscowDay() {
  return new Date().toLocaleDateString('en-CA', { timeZone: 'Europe/Moscow' });
}

async function getOptionalUser(req) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return null;
  const { rows } = await pool.query(
    'SELECT s.user_id, u.email FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = $1 AND s.expires_at > now()',
    [hashToken(token)]
  );
  return rows.length ? { id: rows[0].user_id, email: rows[0].email } : null;
}

async function reserveGeneration(req, res) {
  const day = moscowDay();
  if (day !== usageDay) { usageDay = day; usageGlobal = 0; }
  if (usageGlobal >= DAILY_LIMIT_GLOBAL) { res.status(429).json({ error: 'global_limit' }); return null; }

  const user = await getOptionalUser(req);
  if (user) {
    if (UNLIMITED_EMAILS.includes(String(user.email || '').toLowerCase())) { usageGlobal++; return { unlimited: true }; }
    const userId = user.id;

    // Сначала пробуем месячный лимит по платному тарифу.
    const tariffRows = await pool.query(
      `UPDATE users SET tariff_generations_used = tariff_generations_used + 1
       WHERE id = $1 AND tariff != 'free' AND tariff_period_end > now()
         AND tariff_generations_used < tariff_generations_limit
       RETURNING tariff_generations_used`,
      [userId]
    );
    if (tariffRows.rows.length) { usageGlobal++; return { userId, source: 'tariff' }; }

    // Затем — докупленные отдельно генерации (не сгорают по тарифному периоду).
    const topupRows = await pool.query(
      'UPDATE users SET topup_generations = topup_generations - 1 WHERE id = $1 AND topup_generations > 0 RETURNING topup_generations',
      [userId]
    );
    if (topupRows.rows.length) { usageGlobal++; return { userId, source: 'topup' }; }

    // И только потом — бесплатный лимит на весь аккаунт.
    const { rows } = await pool.query(
      'UPDATE users SET generations_used = generations_used + 1 WHERE id = $1 AND generations_used < $2 RETURNING generations_used',
      [userId, GEN_LIMIT_TOTAL]
    );
    if (!rows.length) { res.status(429).json({ error: 'limit_reached' }); return null; }
    usageGlobal++;
    return { userId, source: 'free' };
  }

  // Без регистрации сюда дойти нельзя — requireAuth на /generate и /generate-apartment
  // отклоняет анонимные запросы раньше, чем вызывается эта функция.
  res.status(401).json({ error: 'not_authenticated' });
  return null;
}

async function releaseGeneration(reserved) {
  if (!reserved) return;
  try {
    if (reserved.userId) {
      if (reserved.source === 'tariff') {
        await pool.query('UPDATE users SET tariff_generations_used = GREATEST(tariff_generations_used - 1, 0) WHERE id = $1', [reserved.userId]);
      } else if (reserved.source === 'topup') {
        await pool.query('UPDATE users SET topup_generations = topup_generations + 1 WHERE id = $1', [reserved.userId]);
      } else {
        await pool.query('UPDATE users SET generations_used = GREATEST(generations_used - 1, 0) WHERE id = $1', [reserved.userId]);
      }
    }
  } catch (e) { console.error(e); }
  if (usageGlobal > 0) usageGlobal--;
}

// ===================================================================
// Реферальная программа: по 1 генерации приглашённому и пригласившему,
// когда приглашённый зарегистрировался по коду и подтвердил почту (первой
// генерации дожидаться не нужно — бонус должен быть виден в личном кабинете
// сразу после подтверждения почты).
// Без сторонних сервисов и без новых персональных данных — только id пригласившего пользователя.
// ===================================================================
const REFERRAL_BONUS_GENERATIONS = 1;
const REFERRAL_MAX_INVITES = 20;

async function onGenerationSuccess(userId) {
  try {
    await pool.query('UPDATE users SET generations_completed_count = generations_completed_count + 1 WHERE id = $1', [userId]);
  } catch (e) { console.error('onGenerationSuccess error:', e); }
}

async function maybeCreditReferralBonus(userId) {
  const { rows } = await pool.query(
    'SELECT referred_by, email_verified, referral_bonus_awarded FROM users WHERE id = $1',
    [userId]
  );
  if (!rows.length) return;
  const u = rows[0];
  if (!u.referred_by || !u.email_verified || u.referral_bonus_awarded) return;

  const countRows = await pool.query(
    'SELECT COUNT(*)::int AS c FROM users WHERE referred_by = $1 AND referral_bonus_awarded = TRUE',
    [u.referred_by]
  );
  if (countRows.rows[0].c >= REFERRAL_MAX_INVITES) return;

  // Атомарно "забираем" право на начисление — если два запроса пришли одновременно, второй ничего не найдёт и выйдет.
  const claimed = await pool.query(
    'UPDATE users SET referral_bonus_awarded = TRUE WHERE id = $1 AND referral_bonus_awarded = FALSE RETURNING id',
    [userId]
  );
  if (!claimed.rows.length) return;

  await pool.query('UPDATE users SET topup_generations = topup_generations + $1 WHERE id = $2', [REFERRAL_BONUS_GENERATIONS, userId]);
  await pool.query('UPDATE users SET topup_generations = topup_generations + $1 WHERE id = $2', [REFERRAL_BONUS_GENERATIONS, u.referred_by]);
}

async function ensureReferralCode(userId) {
  const { rows } = await pool.query('SELECT referral_code FROM users WHERE id = $1', [userId]);
  if (rows[0] && rows[0].referral_code) return rows[0].referral_code;
  let code = null;
  for (let attempt = 0; attempt < 5 && !code; attempt++) {
    const candidate = crypto.randomBytes(3).toString('hex').toUpperCase();
    try {
      await pool.query('UPDATE users SET referral_code = $1 WHERE id = $2', [candidate, userId]);
      code = candidate;
    } catch (e) {
      if (e.code !== '23505') throw e;
    }
  }
  return code;
}

function parseUserReference(dataUrl) {
  if (typeof dataUrl !== 'string' || dataUrl.length > 4 * 1024 * 1024) return null;
  const m = dataUrl.match(/^data:(image\/[a-z0-9.+-]+);base64,([A-Za-z0-9+/=]+)$/i);
  if (!m) return null;
  return { buffer: Buffer.from(m[2], 'base64'), mimetype: m[1] };
}

let cachedToken = null;
let tokenExpiresAt = 0;

async function getAccessToken() {
  if (cachedToken && Date.now() < tokenExpiresAt - 10000) return cachedToken;
  const resp = await fetch(OAUTH_URL, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Accept': 'application/json',
      'RqUID': crypto.randomUUID(),
      'Authorization': 'Basic ' + AUTH_KEY
    },
    body: 'scope=GIGACHAT_API_PERS'
  });
  const text = await resp.text();
  if (!resp.ok) throw new Error('oauth ' + resp.status + ': ' + text);
  const data = JSON.parse(text);
  cachedToken = data.access_token;
  tokenExpiresAt = data.expires_at;
  return cachedToken;
}

async function uploadImage(token, buffer, filename, mimetype) {
  const form = new FormData();
  form.append('file', new Blob([buffer], { type: mimetype || 'image/jpeg' }), filename || 'room.jpg');
  form.append('purpose', 'general');
  const resp = await fetch(API_BASE + '/files', {
    method: 'POST',
    headers: { 'Authorization': 'Bearer ' + token },
    body: form
  });
  const text = await resp.text();
  if (!resp.ok) throw new Error('upload ' + resp.status + ': ' + text);
  const data = JSON.parse(text);
  return data.id;
}

const CANONICAL_STYLE_KEYS = ['scandinavian', 'minimalism', 'loft', 'classic', 'japandi', 'boho'];

async function classifyStyleKey(token, fileId) {
  try {
    const resp = await fetch(API_BASE + '/chat/completions', {
      method: 'POST',
      headers: { 'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model: 'GigaChat-2-Max',
        messages: [{
          role: 'user',
          content: 'Посмотри на интерьер комнаты на фото и выбери ОДНО ближайшее слово из списка, которое лучше всего описывает стиль: scandinavian, minimalism, loft, classic, japandi, boho. Ответь только этим одним словом на английском, без пояснений.',
          attachments: [fileId]
        }]
      })
    });
    const text = await resp.text();
    if (!resp.ok) return 'scandinavian';
    const data = JSON.parse(text);
    const content = ((data.choices && data.choices[0] && data.choices[0].message && data.choices[0].message.content) || '').toLowerCase();
    return CANONICAL_STYLE_KEYS.find(k => content.includes(k)) || 'scandinavian';
  } catch (e) {
    return 'scandinavian';
  }
}

const FURNITURE_TYPE_WORDS = ['диван', 'кресло', 'кровать', 'стол', 'стул', 'шкаф', 'полка', 'зеркало', 'ковёр', 'светильник', 'тумба', 'комод', 'пуф'];
const FURNITURE_COLOR_WORDS = ['белый', 'бежевый', 'серый', 'чёрный', 'коричневый', 'зелёный', 'синий', 'розовый', 'жёлтый'];

async function describeGeneratedFurniture(token, fileId) {
  try {
    const resp = await fetch(API_BASE + '/chat/completions', {
      method: 'POST',
      headers: { 'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        model: 'GigaChat-2-Max',
        messages: [{
          role: 'user',
          content: 'Ты видишь готовую картинку интерьера комнаты. Перечисли всю мебель на ней, не более 5 предметов. ' +
            'Для типа мебели используй ровно одно слово из этого списка: ' + FURNITURE_TYPE_WORDS.join(', ') + ' — выбери максимально близкое слово, даже если предмет не идеально ему соответствует. ' +
            'Для цвета используй ровно одно слово из этого списка: ' + FURNITURE_COLOR_WORDS.join(', ') + ' — выбери ближайший цвет. ' +
            'Не пиши ничего, кроме списка. Формат строго построчно: тип - цвет. Пример:\nкровать - коричневый\nстол - белый\nполка - коричневый',
          attachments: [fileId]
        }]
      })
    });
    const text = await resp.text();
    if (!resp.ok) return [];
    const data = JSON.parse(text);
    const content = (data.choices && data.choices[0] && data.choices[0].message && data.choices[0].message.content) || '';
    const items = [];
    content.split('\n').forEach(line => {
      const m = line.match(/([а-яё]+)\s*-\s*([а-яё]+)/i);
      if (!m) return;
      const type = m[1].toLowerCase().trim();
      const color = m[2].toLowerCase().trim();
      if (FURNITURE_TYPE_WORDS.includes(type) && FURNITURE_COLOR_WORDS.includes(color)) items.push({ type, color });
    });
    return items;
  } catch (e) {
    return [];
  }
}

// Убираем EXIF-метаданные (GPS-координаты квартиры, модель и серийник устройства, автор) из фото,
// которое прислал пользователь, перед тем как оно уйдёт в Google Gemini — по рекомендации юриста,
// чтобы передача не превращалась в передачу персональных данных. sharp() по умолчанию не копирует
// метаданные в результат (если не вызывать withMetadata()), .rotate() без аргументов сначала
// физически разворачивает кадр по EXIF-ориентации, чтобы фото не легло набок после удаления этого тега.
async function stripImageMetadata(buffer, mimetype) {
  try {
    const isPng = /png/i.test(mimetype || '');
    const img = sharp(buffer).rotate();
    const out = isPng ? await img.png().toBuffer() : await img.jpeg({ quality: 92 }).toBuffer();
    return { buffer: out, mimetype: isPng ? 'image/png' : 'image/jpeg' };
  } catch (e) {
    console.error('exif strip failed, sending original buffer:', e && e.message);
    return { buffer, mimetype };
  }
}

// Простая локальная проверка комментария пользователя на явные персональные данные
// (телефон, email, номера документов) — выполняется здесь же, на сервере в РФ, без
// обращения к каким-либо внешним сервисам. Комментарий всё равно уходит в Gemini вместе
// с фото мебели (для функций "отредактировать дизайн" и "точно такой же"), поэтому перед
// отправкой нужно убедиться, что в нём нет персональных данных — аналогично тому, как
// фото проверяются на наличие людей/документов перед отправкой.
const COMMENT_PHONE_RE = /(\+7|8)[\s\-]?\(?\d{3}\)?[\s\-]?\d{3}[\s\-]?\d{2}[\s\-]?\d{2}/;
const COMMENT_EMAIL_RE = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i;
const COMMENT_LONGDIGITS_RE = /\d[\d\s\-]{9,}\d/; // 10+ цифр подряд (паспорт, карта, СНИЛС и т.п.)
// Адресные маркеры — "улица", "проспект" и т.п. однозначны и ловятся всегда; "д." и "дом" (номер дома)
// и "кв." (номер квартиры) требуют рядом цифру, иначе ловили бы обычные фразы вроде "и т.д.",
// "20 кв.м" или "дом в скандинавском стиле", не имеющие отношения к адресу.
const COMMENT_ADDRESS_WORD_RE = /(?:^|[^a-zа-яё])(ул\.|улица|проспект|пр-т|пр-кт|переулок|шоссе|набережная|бульвар|квартира)(?:[^a-zа-яё]|$)/i;
const COMMENT_ADDRESS_NUMBERED_RE = /(?:^|[^a-zа-яё])(д\.|дом|кв\.)\s*№?\s*\d/i;
function containsLikelyPersonalData(text) {
  if (!text) return false;
  return COMMENT_PHONE_RE.test(text) || COMMENT_EMAIL_RE.test(text) || COMMENT_LONGDIGITS_RE.test(text) ||
    COMMENT_ADDRESS_WORD_RE.test(text) || COMMENT_ADDRESS_NUMBERED_RE.test(text);
}

// Проверка загруженного фото перед генерацией (есть ли люди/документы/т.п.) теперь выполняется
// на relay (см. gemini-relay/server.js) — та же логика, просто физически вызывается оттуда.
// Если relay недоступен или ответил с ошибкой — пропускаем фото (fail-open), как было раньше.
async function checkRoomPhoto(buffer, mimetype) {
  try {
    return await callRelay('/check-photo', { image: buffer.toString('base64'), mimetype });
  } catch (e) {
    console.error('relay check-photo failed:', e && e.message);
    return { ok: true, reason: '' };
  }
}

// Та же проверка на людей/документы, но для фото-образца мебели, которое пользователь может
// прикрепить отдельно к комментарию ("точно такой диван, как на этом фото") — в отличие от
// основного фото комнаты, это может быть один предмет мебели крупным планом, а не интерьер.
async function checkReferencePhoto(buffer, mimetype) {
  try {
    return await callRelay('/check-reference-photo', { image: buffer.toString('base64'), mimetype });
  } catch (e) {
    console.error('relay check-reference-photo failed:', e && e.message);
    return { ok: true, reason: '' };
  }
}

app.post('/generate', requireAuth, upload.single('image'), async (req, res) => {
  let reserved = null;
  try {
    if (PAUSE_GOOGLE_GENERATION) { res.status(503).json({ error: 'generation_temporarily_paused' }); return; }
    if (!req.file) { res.status(400).json({ error: 'no image' }); return; }
    { const cleaned = await stripImageMetadata(req.file.buffer, req.file.mimetype); req.file.buffer = cleaned.buffer; req.file.mimetype = cleaned.mimetype; }
    const roomCheck = await checkRoomPhoto(req.file.buffer, req.file.mimetype);
    if (!roomCheck.ok) { res.status(400).json({ error: 'photo_rejected', reason: roomCheck.reason || 'Загрузите, пожалуйста, фото комнаты без людей.' }); return; }
    let userRef = parseUserReference(req.body.userReferenceImage);
    if (userRef) {
      userRef = await stripImageMetadata(userRef.buffer, userRef.mimetype);
      const userRefCheck = await checkReferencePhoto(userRef.buffer, userRef.mimetype);
      if (!userRefCheck.ok) { res.status(400).json({ error: 'photo_rejected', reason: userRefCheck.reason || 'Фото-образец не должно содержать людей, лица или документы.' }); return; }
    }
    const userComment = (req.body.comment || '').trim();
    if (containsLikelyPersonalData(userComment)) { res.status(400).json({ error: 'comment_rejected' }); return; }
    reserved = await reserveGeneration(req, res);
    if (!reserved) return;
    const styleGuidance = req.body.prompt || '';

    let referenceUrls = [];
    try { referenceUrls = JSON.parse(req.body.referenceImageUrls || '[]'); } catch (e) {}
    let refNames = [];
    try { refNames = JSON.parse(req.body.referenceNames || '[]'); } catch (e) {}
    const palette = String(req.body.palette || '').slice(0, 200);
    const renovationMode = req.body.renovationMode === 'decor' ? 'decor' : 'full';

    const relayResult = await callRelay('/generate', {
      styleGuidance, userComment, palette, renovationMode,
      referenceImageUrls: referenceUrls, referenceNames: refNames,
      mainImage: { data: req.file.buffer.toString('base64'), mimetype: req.file.mimetype },
      userRefImage: userRef ? { data: userRef.buffer.toString('base64'), mimetype: userRef.mimetype } : null
    });
    const resultBuffer = Buffer.from(relayResult.image, 'base64');
    const mimeType = relayResult.mimeType;
    const matched = relayResult.matched;
    const refOrigIndex = relayResult.refOrigIndex || [];
    if (matched) res.set('X-Matched-Items', matched.map(i => refOrigIndex[i]).join(','));
    res.set('X-Used-Items', refOrigIndex.join(','));

    const token = await getAccessToken();
    const resultFileId = await uploadImage(token, resultBuffer, 'result.jpg', mimeType);
    const furnitureList = await describeGeneratedFurniture(token, resultFileId);

    await onGenerationSuccess(req.user.id);
    res.set('Content-Type', mimeType);
    res.set('X-Furniture-List', encodeURIComponent(JSON.stringify(furnitureList)));
    res.send(resultBuffer);
  } catch (err) {
    await releaseGeneration(reserved);
    console.error(err);
    res.status(500).json({ error: String(err.message || err) });
  }
});

app.post('/classify-style', upload.single('image'), async (req, res) => {
  try {
    if (!req.file) { res.status(400).json({ error: 'no image' }); return; }
    const token = await getAccessToken();
    const fileId = await uploadImage(token, req.file.buffer, 'target.jpg', req.file.mimetype);
    const styleKey = await classifyStyleKey(token, fileId);
    res.json({ styleKey });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: String(err.message || err) });
  }
});

app.post('/generate-apartment', requireAuth, upload.fields([{ name: 'image', maxCount: 1 }, { name: 'apartmentPhotos', maxCount: 7 }]), async (req, res) => {
  let reserved = null;
  try {
    if (PAUSE_GOOGLE_GENERATION) { res.status(503).json({ error: 'generation_temporarily_paused' }); return; }
    const targetFile = req.files && req.files.image && req.files.image[0];
    const styleFiles = (req.files && req.files.apartmentPhotos) || [];
    if (!targetFile) { res.status(400).json({ error: 'no image' }); return; }
    if (!styleFiles.length) { res.status(400).json({ error: 'no apartment photos' }); return; }
    { const cleaned = await stripImageMetadata(targetFile.buffer, targetFile.mimetype); targetFile.buffer = cleaned.buffer; targetFile.mimetype = cleaned.mimetype; }
    await Promise.all(styleFiles.map(async f => { const cleaned = await stripImageMetadata(f.buffer, f.mimetype); f.buffer = cleaned.buffer; f.mimetype = cleaned.mimetype; }));
    // Проверяем не только главное фото, но и все остальные фото квартиры — они тоже уходят в Google.
    const allRoomChecks = await Promise.all([targetFile, ...styleFiles].map(f => checkRoomPhoto(f.buffer, f.mimetype)));
    const firstBadCheck = allRoomChecks.find(c => !c.ok);
    if (firstBadCheck) { res.status(400).json({ error: 'photo_rejected', reason: firstBadCheck.reason || 'Загрузите, пожалуйста, фото комнаты без людей.' }); return; }
    let userRef = parseUserReference(req.body.userReferenceImage);
    if (userRef) {
      userRef = await stripImageMetadata(userRef.buffer, userRef.mimetype);
      const userRefCheck = await checkReferencePhoto(userRef.buffer, userRef.mimetype);
      if (!userRefCheck.ok) { res.status(400).json({ error: 'photo_rejected', reason: userRefCheck.reason || 'Фото-образец не должно содержать людей, лица или документы.' }); return; }
    }
    const userComment = (req.body.comment || '').trim();
    if (containsLikelyPersonalData(userComment)) { res.status(400).json({ error: 'comment_rejected' }); return; }
    reserved = await reserveGeneration(req, res);
    if (!reserved) return;

    const room = req.body.room || '';
    const budgetPrompt = req.body.budgetPrompt || '';

    let referenceUrls = [];
    try { referenceUrls = JSON.parse(req.body.referenceImageUrls || '[]'); } catch (e) {}
    let refNames = [];
    try { refNames = JSON.parse(req.body.referenceNames || '[]'); } catch (e) {}

    const renovationMode = req.body.renovationMode === 'decor' ? 'decor' : 'full';
    const relayResult = await callRelay('/generate-apartment', {
      room, budgetPrompt, userComment, renovationMode,
      referenceImageUrls: referenceUrls, referenceNames: refNames,
      mainImage: { data: targetFile.buffer.toString('base64'), mimetype: targetFile.mimetype },
      apartmentImages: styleFiles.map(f => ({ data: f.buffer.toString('base64'), mimetype: f.mimetype })),
      userRefImage: userRef ? { data: userRef.buffer.toString('base64'), mimetype: userRef.mimetype } : null
    });
    const resultBuffer = Buffer.from(relayResult.image, 'base64');
    const mimeType = relayResult.mimeType;
    const matched = relayResult.matched;
    const refOrigIndex = relayResult.refOrigIndex || [];
    if (matched) res.set('X-Matched-Items', matched.map(i => refOrigIndex[i]).join(','));
    res.set('X-Used-Items', refOrigIndex.join(','));

    await onGenerationSuccess(req.user.id);
    res.set('Content-Type', mimeType);
    res.send(resultBuffer);
  } catch (err) {
    await releaseGeneration(reserved);
    console.error(err);
    res.status(500).json({ error: String(err.message || err) });
  }
});

// Замена одного предмета в уже готовом дизайне — отдельная генерация (списывает такую же
// генерацию, как обычная), но на вход идёт не исходное фото комнаты, а уже готовый результат
// + фото нового товара; меняется только этот предмет, остальное остаётся как было.
app.post('/replace-item', requireAuth, upload.single('image'), async (req, res) => {
  let reserved = null;
  try {
    if (PAUSE_GOOGLE_GENERATION) { res.status(503).json({ error: 'generation_temporarily_paused' }); return; }
    if (!req.file) { res.status(400).json({ error: 'no image' }); return; }
    { const cleaned = await stripImageMetadata(req.file.buffer, req.file.mimetype); req.file.buffer = cleaned.buffer; req.file.mimetype = cleaned.mimetype; }
    const roomCheck = await checkRoomPhoto(req.file.buffer, req.file.mimetype);
    if (!roomCheck.ok) { res.status(400).json({ error: 'photo_rejected', reason: roomCheck.reason || 'Не удалось обработать изображение.' }); return; }

    const oldItemName = String(req.body.oldItemName || '').slice(0, 200);
    const newItemName = String(req.body.newItemName || '').slice(0, 200);
    const newItemImageUrl = String(req.body.newItemImageUrl || '').slice(0, 500);
    if (!newItemImageUrl) { res.status(400).json({ error: 'no_new_item' }); return; }

    reserved = await reserveGeneration(req, res);
    if (!reserved) return;

    const relayResult = await callRelay('/replace-item', {
      oldItemName, newItemName, newItemImageUrl,
      mainImage: { data: req.file.buffer.toString('base64'), mimetype: req.file.mimetype }
    });
    const resultBuffer = Buffer.from(relayResult.image, 'base64');
    await onGenerationSuccess(req.user.id);
    res.set('Content-Type', relayResult.mimeType);
    res.send(resultBuffer);
  } catch (err) {
    await releaseGeneration(reserved);
    console.error(err);
    res.status(500).json({ error: String(err.message || err) });
  }
});

const SUPPORT_SYSTEM_PROMPT_RU = 'Ты — дружелюбный ассистент поддержки сайта Room Factory. Room Factory — это сайт, где пользователь загружает фото своей комнаты, а ИИ создаёт варианты дизайна интерьера в выбранном стиле (скандинавский, минимализм, лофт, классика, japandi, бохо) примерно за 1 минуту. ' +
  'Пользователь может выбрать тип комнаты, цветовую гамму, бюджет ремонта, магазин мебели из списка — после генерации сайт показывает похожую мебель из каталога этого магазина. ' +
  'Есть тест на определение подходящего стиля (сравнение пар фото), и отдельный раздел «Стиль квартиры» (в боковом меню) — там можно загрузить фото комнаты для переделки плюс несколько фото других комнат квартиры, и ИИ подберёт дизайн, вписывающийся в общий стиль всей квартиры. ' +
  'Есть личный кабинет с историей сгенерированных дизайнов. После регистрации доступна 1 бесплатная генерация, дальше — платные тарифы Start, Plus и Pro (подробности на странице room-factory.ru/tariffs.html). ' +
  'Всегда обращайся к пользователю на «Вы». Отвечай МАКСИМАЛЬНО КОРОТКО — 1-3 предложения, без длинных списков и вступлений, по-русски (если пользователь не написал на другом языке — тогда отвечай на его языке). Если вопрос не связан с сайтом Room Factory или ты не знаешь точного ответа — вежливо предложи написать на help@room-factory.ru. Не выдумывай факты о сервисе, которых нет в этом описании. Не давай юридических, налоговых или медицинских консультаций.';

app.post('/support-chat', express.json(), async (req, res) => {
  try {
    const message = (req.body && req.body.message || '').toString().slice(0, 2000);
    const history = Array.isArray(req.body && req.body.history) ? req.body.history.slice(-10) : [];
    if (!message) { res.status(400).json({ error: 'no message' }); return; }

    const token = await getAccessToken();
    const messages = [
      { role: 'system', content: SUPPORT_SYSTEM_PROMPT_RU },
      ...history.filter(m => m && (m.role === 'user' || m.role === 'assistant') && typeof m.content === 'string').map(m => ({ role: m.role, content: m.content.slice(0, 2000) })),
      { role: 'user', content: message }
    ];

    const resp = await fetch(API_BASE + '/chat/completions', {
      method: 'POST',
      headers: { 'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json' },
      body: JSON.stringify({ model: 'GigaChat-2-Max', messages })
    });
    const text = await resp.text();
    if (!resp.ok) throw new Error('support-chat ' + resp.status + ': ' + text);
    const data = JSON.parse(text);
    const reply = (data.choices && data.choices[0] && data.choices[0].message && data.choices[0].message.content) || '';
    res.json({ reply });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: String(err.message || err) });
  }
});

// ===================================================================
// Своя авторизация (замена Supabase Auth) + история (замена Supabase DB)
// ===================================================================

let dbSsl = { rejectUnauthorized: false };
(async () => {
  try {
    const resp = await fetch('https://st.timeweb.com/cloud-static/ca.crt');
    if (resp.ok) {
      const ca = await resp.text();
      if (ca.includes('BEGIN CERTIFICATE')) dbSsl = { ca, rejectUnauthorized: true };
    }
  } catch (e) { console.error('Не удалось скачать сертификат Timeweb, используем менее строгий SSL:', e.message); }
})();

const pool = new Pool({
  host: process.env.PGHOST,
  port: process.env.PGPORT ? parseInt(process.env.PGPORT, 10) : 5432,
  user: process.env.PGUSER,
  password: process.env.PGPASSWORD,
  database: process.env.PGDATABASE,
  ssl: process.env.PGHOST ? { rejectUnauthorized: false } : false
});

// ===================================================================
// Хранение файлов (фото и результаты генераций) — Timeweb Cloud S3.
// Бакет публичный на чтение, поэтому GET отдаём простой публичной ссылкой;
// для PUT/DELETE нужна подпись запроса (AWS Signature V4, пакет aws4).
// ===================================================================
const TIMEWEB_S3_ENDPOINT = process.env.TIMEWEB_S3_ENDPOINT || 'https://s3.twcstorage.ru';
const TIMEWEB_S3_REGION = process.env.TIMEWEB_S3_REGION || 'ru-1';
const TIMEWEB_S3_BUCKET = process.env.TIMEWEB_S3_BUCKET;
const TIMEWEB_S3_ACCESS_KEY = process.env.TIMEWEB_S3_ACCESS_KEY;
const TIMEWEB_S3_SECRET_KEY = process.env.TIMEWEB_S3_SECRET_KEY;

function timewebS3PublicUrl(path) {
  return TIMEWEB_S3_ENDPOINT + '/' + TIMEWEB_S3_BUCKET + '/' + path;
}

async function timewebS3Request(method, path, body, contentType) {
  if (!TIMEWEB_S3_BUCKET || !TIMEWEB_S3_ACCESS_KEY || !TIMEWEB_S3_SECRET_KEY) {
    throw new Error('Timeweb S3 не настроен на сервере (проверьте переменные TIMEWEB_S3_* в Render)');
  }
  const endpointUrl = new URL(TIMEWEB_S3_ENDPOINT);
  const opts = {
    host: endpointUrl.host,
    path: '/' + TIMEWEB_S3_BUCKET + '/' + path,
    service: 's3',
    region: TIMEWEB_S3_REGION,
    method,
    headers: contentType ? { 'Content-Type': contentType } : {}
  };
  if (body) opts.body = body;
  aws4.sign(opts, { accessKeyId: TIMEWEB_S3_ACCESS_KEY, secretAccessKey: TIMEWEB_S3_SECRET_KEY });

  const resp = await fetch(TIMEWEB_S3_ENDPOINT + opts.path, {
    method,
    headers: opts.headers,
    body
  });
  if (!resp.ok) throw new Error('Timeweb S3 ' + method + ' ' + resp.status + ': ' + (await resp.text()));
  return resp;
}

// Почта — через HTTPS API Unisender, а не через SMTP: Timeweb App Platform (как и
// Render раньше) блокирует исходящие SMTP-порты (465/587) у приложений, обычный
// HTTPS — нет, поэтому именно так это уже было сделано и проверено раньше.
const UNISENDER_API_KEY = process.env.UNISENDER_API_KEY;
const UNISENDER_SENDER_EMAIL = process.env.UNISENDER_SENDER_EMAIL;
// Unisender требует list_id в sendEmail, даже для одиночных писем вне рассылки.
// Получатель берётся из параметра email, в список он не добавляется и не виден
// в контактах — лимит бесплатного тарифа (100 контактов) это не расходует.
const UNISENDER_LIST_ID = process.env.UNISENDER_LIST_ID || '1';
const REQUIRE_EMAIL_VERIFICATION = process.env.REQUIRE_EMAIL_VERIFICATION === 'true';

async function sendMail(to, subject, text) {
  if (!UNISENDER_API_KEY || !UNISENDER_SENDER_EMAIL) {
    console.error('Почтовый сервис не настроен, письмо не отправлено:', to, subject);
    return;
  }
  const params = new URLSearchParams({
    format: 'json',
    api_key: UNISENDER_API_KEY,
    email: to,
    sender_name: 'Room Factory',
    sender_email: UNISENDER_SENDER_EMAIL,
    list_id: UNISENDER_LIST_ID,
    subject,
    body: text.replace(/\n/g, '<br>')
  });
  const resp = await fetch('https://api.unisender.com/ru/api/sendEmail', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: params.toString()
  });
  const data = await resp.json();
  if (!resp.ok || data.error) {
    throw new Error('Unisender API: ' + (data.error || resp.status));
  }
}

function isValidEmail(email) {
  return typeof email === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 200;
}

// Ссылка «Отписаться» в рекламных письмах: токен — HMAC от email, ничего не хранить
// в базе не нужно, ссылка работает без входа в аккаунт. См. эндпоинт GET /unsubscribe.
const UNSUBSCRIBE_SECRET = process.env.UNSUBSCRIBE_SECRET || RELAY_SHARED_SECRET || 'room-factory-unsubscribe';
function unsubscribeToken(email) {
  return crypto.createHmac('sha256', UNSUBSCRIBE_SECRET).update(String(email).trim().toLowerCase()).digest('hex').slice(0, 32);
}
function unsubscribeLink(email) {
  return 'https://room-factory.ru/unsubscribe?email=' + encodeURIComponent(email) + '&token=' + unsubscribeToken(email);
}

// Все рекламные и информационные письма (в отличие от служебных — код подтверждения,
// сброс пароля, статус подписки) должны идти через эту функцию: она сама проверяет
// galочку marketing_consent перед отправкой и сама добавляет ссылку «Отписаться».
async function sendMarketingMail(email, subject, text) {
  let rows;
  try {
    ({ rows } = await pool.query('SELECT marketing_consent FROM users WHERE email = $1', [email]));
  } catch (e) {
    console.error('Не удалось проверить marketing_consent перед рекламной рассылкой:', email, e);
    return;
  }
  if (!rows.length || !rows[0].marketing_consent) return;
  const footer = '\n\n---\nВы получили это письмо, потому что подписаны на рассылку Room Factory.\nОтписаться: ' + unsubscribeLink(email);
  await sendMail(email, subject, text + footer);
}

function hasMailServer(email) {
  return new Promise((resolve) => {
    const domain = email.split('@')[1];
    if (!domain) { resolve(false); return; }
    dns.resolveMx(domain, (err, addresses) => {
      resolve(!err && addresses && addresses.length > 0);
    });
  });
}

function generateCode() {
  return String(crypto.randomInt(100000, 1000000));
}

function hashToken(token) {
  return crypto.createHash('sha256').update(token).digest('hex');
}

async function createSession(userId) {
  const token = crypto.randomBytes(32).toString('hex');
  const expiresAt = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000); // 30 дней
  await pool.query(
    'INSERT INTO sessions (token_hash, user_id, expires_at) VALUES ($1, $2, $3)',
    [hashToken(token), userId, expiresAt]
  );
  return token;
}

async function requireAuth(req, res, next) {
  try {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : null;
    if (!token) { res.status(401).json({ error: 'not_authenticated' }); return; }
    const { rows } = await pool.query(
      'SELECT s.user_id, u.email FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = $1 AND s.expires_at > now()',
      [hashToken(token)]
    );
    if (!rows.length) { res.status(401).json({ error: 'not_authenticated' }); return; }
    req.user = { id: rows[0].user_id, email: rows[0].email };
    next();
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'server_error' });
  }
}

app.post('/auth/register', authRateLimit('register', 10, 15 * 60 * 1000), express.json(), async (req, res) => {
  try {
    const email = (req.body.email || '').trim().toLowerCase();
    const password = req.body.password || '';
    const marketingConsent = req.body.marketingConsent === true;
    if (!isValidEmail(email)) { res.status(400).json({ error: 'invalid_email' }); return; }
    if (password.length < 8) { res.status(400).json({ error: 'weak_password' }); return; }
    if (!(await hasMailServer(email))) { res.status(400).json({ error: 'invalid_email' }); return; }

    const existing = await pool.query('SELECT id, email_verified FROM users WHERE email = $1', [email]);
    if (existing.rows.length) { res.status(409).json({ error: 'email_taken' }); return; }

    // Реферальная программа: если при переходе по ссылке в браузере сохранился код, привязываем нового
    // пользователя к пригласившему. Самого себя пригласить так не получится — email уникален, аккаунт с таким
    // email уже существует (проверка выше), так что код собственной же ссылки ни на что не повлияет.
    let referredBy = null;
    const referralCodeInput = String(req.body.referralCode || '').trim().toUpperCase().slice(0, 20);
    if (referralCodeInput) {
      const ref = await pool.query('SELECT id FROM users WHERE referral_code = $1', [referralCodeInput]);
      if (ref.rows.length) referredBy = ref.rows[0].id;
    }

    const passwordHash = await bcrypt.hash(password, 10);
    let userId = null;
    for (let attempt = 0; attempt < 5 && !userId; attempt++) {
      const referralCode = crypto.randomBytes(3).toString('hex').toUpperCase();
      try {
        const inserted = await pool.query(
          'INSERT INTO users (email, password_hash, email_verified, marketing_consent, referral_code, referred_by) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id',
          [email, passwordHash, !REQUIRE_EMAIL_VERIFICATION, marketingConsent, referralCode, referredBy]
        );
        userId = inserted.rows[0].id;
      } catch (e) {
        if (e.code !== '23505') throw e;
      }
    }
    if (!userId) { res.status(500).json({ error: 'server_error' }); return; }

    if (!REQUIRE_EMAIL_VERIFICATION) {
      const token = await createSession(userId);
      res.json({ token, user: { id: userId, email, first_name: null, last_name: null, phone: null, preferred_style: null } });
      return;
    }

    const code = generateCode();
    await pool.query(
      'INSERT INTO email_verification_codes (user_id, code, expires_at) VALUES ($1, $2, now() + interval \'15 minutes\')',
      [userId, code]
    );
    await sendMail(email, 'Код подтверждения Room Factory', 'Ваш код подтверждения: ' + code + '\n\nОн действует 15 минут.');

    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.post('/auth/verify-email', authRateLimit('verify-email', 10, 15 * 60 * 1000), express.json(), async (req, res) => {
  try {
    const email = (req.body.email || '').trim().toLowerCase();
    const code = (req.body.code || '').trim();
    const user = await pool.query('SELECT id, email_verified FROM users WHERE email = $1', [email]);
    if (!user.rows.length) { res.status(400).json({ error: 'invalid_code' }); return; }
    const userId = user.rows[0].id;

    const match = await pool.query(
      'SELECT id FROM email_verification_codes WHERE user_id = $1 AND code = $2 AND used = FALSE AND expires_at > now() ORDER BY created_at DESC LIMIT 1',
      [userId, code]
    );
    if (!match.rows.length) { res.status(400).json({ error: 'invalid_code' }); return; }

    await pool.query('UPDATE email_verification_codes SET used = TRUE WHERE id = $1', [match.rows[0].id]);
    await pool.query('UPDATE users SET email_verified = TRUE WHERE id = $1', [userId]);
    // Если пользователь успел сгенерировать дизайн ещё до подтверждения почты — начисляем реферальный бонус сейчас.
    await maybeCreditReferralBonus(userId);

    const token = await createSession(userId);
    res.json({ token, user: { id: userId, email, first_name: null, last_name: null, phone: null, preferred_style: null } });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.post('/auth/resend-code', authRateLimit('resend-code', 5, 15 * 60 * 1000), express.json(), async (req, res) => {
  try {
    const email = (req.body.email || '').trim().toLowerCase();
    const user = await pool.query('SELECT id, email_verified FROM users WHERE email = $1', [email]);
    if (user.rows.length && !user.rows[0].email_verified) {
      const code = generateCode();
      await pool.query(
        'INSERT INTO email_verification_codes (user_id, code, expires_at) VALUES ($1, $2, now() + interval \'15 minutes\')',
        [user.rows[0].id, code]
      );
      await sendMail(email, 'Код подтверждения Room Factory', 'Ваш код подтверждения: ' + code + '\n\nОн действует 15 минут.');
    }
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.post('/auth/login', authRateLimit('login', 15, 15 * 60 * 1000), express.json(), async (req, res) => {
  try {
    const email = (req.body.email || '').trim().toLowerCase();
    const password = req.body.password || '';
    const user = await pool.query('SELECT id, password_hash, email_verified, first_name, last_name, phone, preferred_style FROM users WHERE email = $1', [email]);
    if (!user.rows.length) { res.status(401).json({ error: 'invalid_credentials' }); return; }

    const ok = await bcrypt.compare(password, user.rows[0].password_hash);
    if (!ok) { res.status(401).json({ error: 'invalid_credentials' }); return; }
    if (REQUIRE_EMAIL_VERIFICATION && !user.rows[0].email_verified) { res.status(403).json({ error: 'email_not_verified' }); return; }

    const token = await createSession(user.rows[0].id);
    res.json({ token, user: {
      id: user.rows[0].id,
      email,
      first_name: user.rows[0].first_name,
      last_name: user.rows[0].last_name,
      phone: user.rows[0].phone,
      preferred_style: user.rows[0].preferred_style
    } });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.post('/auth/logout', requireAuth, express.json(), async (req, res) => {
  try {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : null;
    if (token) await pool.query('DELETE FROM sessions WHERE token_hash = $1', [hashToken(token)]);
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.get('/auth/me', requireAuth, async (req, res) => {
  try {
    const { rows } = await pool.query(
      `SELECT id, email, first_name, last_name, phone, preferred_style,
              tariff, tariff_period_end, tariff_generations_limit, tariff_generations_used,
              generations_used, topup_generations, (yookassa_payment_method_id IS NOT NULL) AS has_saved_payment_method,
              (referred_by IS NOT NULL AND referral_bonus_awarded) AS referral_bonus_received
       FROM users WHERE id = $1`,
      [req.user.id]
    );
    if (!rows.length) { res.status(401).json({ error: 'not_authenticated' }); return; }
    res.json({ user: { ...rows[0], free_generations_limit: GEN_LIMIT_TOTAL } });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.patch('/auth/me', requireAuth, express.json(), async (req, res) => {
  try {
    const firstName = typeof req.body.first_name === 'string' ? req.body.first_name.slice(0, 100) : undefined;
    const lastName = typeof req.body.last_name === 'string' ? req.body.last_name.slice(0, 100) : undefined;
    const phone = typeof req.body.phone === 'string' ? req.body.phone.slice(0, 30) : undefined;
    const preferredStyle = typeof req.body.preferred_style === 'string' ? req.body.preferred_style.slice(0, 50) : undefined;

    const { rows } = await pool.query(
      `UPDATE users SET
         first_name = COALESCE($1, first_name),
         last_name = COALESCE($2, last_name),
         phone = COALESCE($3, phone),
         preferred_style = COALESCE($4, preferred_style)
       WHERE id = $5
       RETURNING id, email, first_name, last_name, phone, preferred_style`,
      [firstName, lastName, phone, preferredStyle, req.user.id]
    );
    res.json({ user: rows[0] });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.post('/auth/request-password-reset', authRateLimit('request-password-reset', 5, 15 * 60 * 1000), express.json(), async (req, res) => {
  try {
    const email = (req.body.email || '').trim().toLowerCase();
    const user = await pool.query('SELECT id FROM users WHERE email = $1', [email]);
    if (user.rows.length) {
      const code = generateCode();
      await pool.query(
        'INSERT INTO password_reset_codes (user_id, code, expires_at) VALUES ($1, $2, now() + interval \'15 minutes\')',
        [user.rows[0].id, code]
      );
      await sendMail(email, 'Восстановление пароля Room Factory', 'Код для сброса пароля: ' + code + '\n\nОн действует 15 минут. Если это были не вы — просто проигнорируйте письмо.');
    }
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.post('/auth/reset-password', authRateLimit('reset-password', 10, 15 * 60 * 1000), express.json(), async (req, res) => {
  try {
    const email = (req.body.email || '').trim().toLowerCase();
    const code = (req.body.code || '').trim();
    const newPassword = req.body.newPassword || '';
    if (newPassword.length < 8) { res.status(400).json({ error: 'weak_password' }); return; }

    const user = await pool.query('SELECT id FROM users WHERE email = $1', [email]);
    if (!user.rows.length) { res.status(400).json({ error: 'invalid_code' }); return; }
    const userId = user.rows[0].id;

    const match = await pool.query(
      'SELECT id FROM password_reset_codes WHERE user_id = $1 AND code = $2 AND used = FALSE AND expires_at > now() ORDER BY created_at DESC LIMIT 1',
      [userId, code]
    );
    if (!match.rows.length) { res.status(400).json({ error: 'invalid_code' }); return; }

    const passwordHash = await bcrypt.hash(newPassword, 10);
    await pool.query('UPDATE password_reset_codes SET used = TRUE WHERE id = $1', [match.rows[0].id]);
    await pool.query('UPDATE users SET password_hash = $1 WHERE id = $2', [passwordHash, userId]);
    await pool.query('DELETE FROM sessions WHERE user_id = $1', [userId]); // разлогиниваем везде из соображений безопасности

    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'server_error' });
  }
});

// ===================================================================
// Оплата тарифов и докупки генераций (ЮKassa)
// ===================================================================

app.post('/payments/promo', authRateLimit('promo', 20, 15 * 60 * 1000), express.json(), (req, res) => {
  const percent = promoPercent(normalizePromo(req.body && req.body.promo));
  if (!percent) { res.status(404).json({ error: 'invalid_promo' }); return; }
  res.json({ percent });
});

app.post('/payments/create', requireAuth, express.json(), async (req, res) => {
  try {
    const planKey = String(req.body.plan || '');
    const isTopup = Object.prototype.hasOwnProperty.call(TOPUP_PLANS, planKey);
    const plan = isTopup ? TOPUP_PLANS[planKey] : TARIFF_PLANS[planKey];
    if (!plan) { res.status(400).json({ error: 'invalid_plan' }); return; }

    const promo = normalizePromo(req.body.promo);
    const percent = promoPercent(promo);
    if (promo && !percent) { res.status(400).json({ error: 'invalid_promo' }); return; }
    const amount = percent ? Math.round(plan.amount * (100 - percent) / 100) : plan.amount;

    const idempotenceKey = crypto.randomUUID();
    const payment = await yookassaRequest('POST', '/payments', {
      amount: { value: amount.toFixed(2), currency: 'RUB' },
      capture: true,
      confirmation: { type: 'redirect', return_url: YOOKASSA_RETURN_URL },
      save_payment_method: !isTopup && YOOKASSA_RECURRING_ENABLED,
      description: 'Room Factory — ' + plan.label + (percent ? ' (промокод ' + promo + ')' : ''),
      metadata: { userId: String(req.user.id), plan: planKey, promo: percent ? promo : '' },
      receipt: buildReceipt(req.user.email, { ...plan, amount })
    }, idempotenceKey);

    await pool.query(
      'INSERT INTO payments (user_id, yookassa_payment_id, tariff, amount, status) VALUES ($1, $2, $3, $4, $5)',
      [req.user.id, payment.id, planKey, amount, payment.status]
    );

    res.json({ confirmationUrl: payment.confirmation && payment.confirmation.confirmation_url });
  } catch (err) {
    console.error('payments/create error:', err);
    res.status(500).json({ error: 'server_error' });
  }
});

// ЮKassa присылает уведомление об изменении статуса платежа сюда. Телу уведомления
// не доверяем напрямую (его теоретически может прислать кто угодно) — при получении
// перепроверяем реальный статус платежа через API ЮKassa своим секретным ключом.
app.post('/payments/webhook', express.json(), async (req, res) => {
  try {
    const paymentId = req.body && req.body.object && req.body.object.id;
    if (!paymentId) { res.sendStatus(200); return; }

    const payment = await yookassaRequest('GET', '/payments/' + paymentId);
    if (!payment || payment.status !== 'succeeded') { res.sendStatus(200); return; }

    const existing = await pool.query('SELECT user_id, tariff, status FROM payments WHERE yookassa_payment_id = $1', [paymentId]);
    if (!existing.rows.length || existing.rows[0].status === 'succeeded') { res.sendStatus(200); return; }

    const userId = existing.rows[0].user_id;
    const planKey = existing.rows[0].tariff;
    const paymentMethodId = payment.payment_method && payment.payment_method.saved ? payment.payment_method.id : null;

    await pool.query('UPDATE payments SET status = $1 WHERE yookassa_payment_id = $2', ['succeeded', paymentId]);

    if (TOPUP_PLANS[planKey]) {
      await pool.query('UPDATE users SET topup_generations = topup_generations + $1 WHERE id = $2', [TOPUP_PLANS[planKey].generations, userId]);
    } else if (TARIFF_PLANS[planKey]) {
      const plan = TARIFF_PLANS[planKey];
      await pool.query(
        `UPDATE users SET tariff = $1, tariff_generations_limit = $2, tariff_generations_used = 0,
           tariff_period_end = now() + interval '30 days',
           yookassa_payment_method_id = COALESCE($3, yookassa_payment_method_id)
         WHERE id = $4`,
        [planKey, plan.generations, paymentMethodId, userId]
      );
    }

    res.sendStatus(200);
  } catch (err) {
    console.error('payments/webhook error:', err);
    res.sendStatus(200); // отвечаем 200 в любом случае, чтобы ЮKassa не долбила повторами из-за нашей внутренней ошибки
  }
});

app.post('/payments/cancel-subscription', requireAuth, express.json(), async (req, res) => {
  try {
    // Текущий оплаченный период остаётся активным до tariff_period_end — просто
    // убираем сохранённый способ оплаты, чтобы автопродление больше не сработало.
    await pool.query('UPDATE users SET yookassa_payment_method_id = NULL WHERE id = $1', [req.user.id]);
    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'server_error' });
  }
});

async function downgradeToFree(userId, email, oldTariffLabel) {
  await pool.query(
    `UPDATE users SET tariff = 'free', tariff_period_end = NULL, tariff_generations_limit = 0,
       tariff_generations_used = 0, yookassa_payment_method_id = NULL WHERE id = $1`,
    [userId]
  );
  try {
    await sendMail(
      email,
      'Не удалось продлить подписку Room Factory',
      'Здравствуйте!\n\nНе получилось списать оплату за тариф «' + oldTariffLabel + '» — подписка переведена на бесплатный тариф.\n\nВы можете оформить подписку заново в личном кабинете: https://room-factory.ru/tariffs.html'
    );
  } catch (e) { console.error('Не удалось отправить письмо о неудачном автопродлении:', e); }
}

// Раз в час проверяем, у кого наступил срок автопродления подписки, и списываем
// сохранённым способом оплаты (без редиректа пользователя). Требует, чтобы ЮKassa
// подтвердила рекуррентные платежи для магазина — иначе запрос просто завершится
// ошибкой, и подписка аккуратно переводится на бесплатный тариф с письмом об этом.
async function chargeRecurringSubscriptions() {
  try {
    const { rows } = await pool.query(
      `SELECT id, email, tariff, yookassa_payment_method_id FROM users
       WHERE tariff != 'free' AND tariff_period_end IS NOT NULL
         AND tariff_period_end <= now() AND yookassa_payment_method_id IS NOT NULL`
    );
    for (const u of rows) {
      const plan = TARIFF_PLANS[u.tariff];
      if (!plan) continue;
      try {
        const idempotenceKey = crypto.randomUUID();
        const payment = await yookassaRequest('POST', '/payments', {
          amount: { value: plan.amount.toFixed(2), currency: 'RUB' },
          capture: true,
          payment_method_id: u.yookassa_payment_method_id,
          description: 'Room Factory — автопродление ' + plan.label,
          receipt: buildReceipt(u.email, plan)
        }, idempotenceKey);

        await pool.query(
          'INSERT INTO payments (user_id, yookassa_payment_id, tariff, amount, status) VALUES ($1, $2, $3, $4, $5)',
          [u.id, payment.id, u.tariff, plan.amount, payment.status]
        );

        if (payment.status === 'succeeded') {
          await pool.query(
            `UPDATE users SET tariff_generations_used = 0, tariff_period_end = now() + interval '30 days' WHERE id = $1`,
            [u.id]
          );
        } else if (payment.status !== 'pending') {
          await downgradeToFree(u.id, u.email, plan.label);
        }
      } catch (e) {
        console.error('Не удалось продлить подписку для', u.email, e);
        await downgradeToFree(u.id, u.email, plan.label);
      }
    }
  } catch (e) {
    console.error('Ошибка выборки подписок для автопродления:', e);
  }
}
setInterval(chargeRecurringSubscriptions, 60 * 60 * 1000).unref();
chargeRecurringSubscriptions();

// ===================================================================
// История генераций
// ===================================================================

async function uploadDesignImage(userId, buffer, mimetype) {
  const ext = mimetype === 'image/png' ? 'png' : 'jpg';
  const path = userId + '/' + Date.now() + '.' + ext;
  await timewebS3Request('PUT', path, buffer, mimetype || 'image/jpeg');
  return timewebS3PublicUrl(path);
}

app.get('/generations', requireAuth, async (req, res) => {
  try {
    const { rows } = await pool.query(
      'SELECT id, name, image_url, style_key, style_label, room_label, store_label, furniture, share_code, created_at FROM generations WHERE user_id = $1 ORDER BY created_at DESC',
      [req.user.id]
    );
    res.json({ generations: rows });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.post('/generations', requireAuth, upload.single('image'), async (req, res) => {
  try {
    if (!req.file) { res.status(400).json({ error: 'no image' }); return; }
    const imageUrl = await uploadDesignImage(req.user.id, req.file.buffer, req.file.mimetype);
    // Список использованной мебели (название/фото/цена/ссылка) — чтобы при открытии
    // сохранённого дизайна показать его целиком, с мебелью под фото. Присылается
    // клиентом как JSON-строка; если она некорректная или слишком длинная — просто
    // не сохраняем мебель, сам дизайн при этом всё равно сохраняется.
    let furniture = null;
    if (typeof req.body.furniture === 'string' && req.body.furniture.length <= 20000) {
      try {
        const parsed = JSON.parse(req.body.furniture);
        if (Array.isArray(parsed)) {
          furniture = parsed.slice(0, 12).map(p => ({
            name: typeof p.name === 'string' ? p.name.slice(0, 200) : '',
            img: typeof p.img === 'string' ? p.img.slice(0, 500) : '',
            price: typeof p.price === 'string' ? p.price.slice(0, 50) : '',
            url: typeof p.url === 'string' ? p.url.slice(0, 500) : ''
          }));
        }
      } catch (e) { /* игнорируем некорректный JSON мебели, дизайн всё равно сохраняем */ }
    }
    const { rows } = await pool.query(
      'INSERT INTO generations (user_id, image_url, style_key, style_label, room_label, store_label, furniture) VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id, name, image_url, style_key, style_label, room_label, store_label, furniture, share_code, created_at',
      [req.user.id, imageUrl, req.body.styleKey || null, req.body.styleLabel || null, req.body.roomLabel || null, req.body.storeLabel || null, furniture ? JSON.stringify(furniture) : null]
    );
    res.json({ generation: rows[0] });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.patch('/generations/:id', requireAuth, express.json(), async (req, res) => {
  try {
    const name = String((req.body && req.body.name) || '').trim().slice(0, 100) || null;
    const { rows } = await pool.query(
      'UPDATE generations SET name = $1 WHERE id = $2 AND user_id = $3 RETURNING id, name',
      [name, req.params.id, req.user.id]
    );
    if (!rows.length) { res.status(404).json({ error: 'not_found' }); return; }
    res.json({ generation: rows[0] });
  } catch (err) {
    console.error('PATCH /generations/:id error:', err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.delete('/generations/:id', requireAuth, async (req, res) => {
  try {
    const { rows } = await pool.query(
      'DELETE FROM generations WHERE id = $1 AND user_id = $2 RETURNING image_url',
      [req.params.id, req.user.id]
    );
    if (!rows.length) { res.status(404).json({ error: 'not_found' }); return; }

    try {
      const marker = '/' + TIMEWEB_S3_BUCKET + '/';
      const idx = rows[0].image_url.indexOf(marker);
      if (idx !== -1) {
        const path = rows[0].image_url.slice(idx + marker.length);
        await timewebS3Request('DELETE', path);
      }
    } catch (e2) { console.error('Не удалось удалить файл из хранилища:', e2); }

    res.json({ ok: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'server_error' });
  }
});

// Реферальная программа: личная ссылка, число приглашённых и начисленных бонусов.
// Код генерируется лениво при первом обращении (так старые аккаунты тоже получают код).
app.get('/referral/me', requireAuth, async (req, res) => {
  try {
    const code = await ensureReferralCode(req.user.id);
    const counts = await pool.query(
      'SELECT COUNT(*)::int AS invited, COUNT(*) FILTER (WHERE referral_bonus_awarded)::int AS bonused FROM users WHERE referred_by = $1',
      [req.user.id]
    );
    res.json({
      code,
      inviteUrl: 'https://room-factory.ru/?ref=' + code,
      invitedCount: counts.rows[0].invited,
      bonusesEarned: counts.rows[0].bonused
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'server_error' });
  }
});

// Избранная мебель — доступно только зарегистрированным. Храним только то, что нужно
// для показа карточки (фото/цена/ссылка), без привязки к конкретной генерации.
app.get('/favorites', requireAuth, async (req, res) => {
  try {
    const { rows } = await pool.query(
      'SELECT id, name, img, price, url, created_at FROM favorites WHERE user_id = $1 ORDER BY created_at DESC',
      [req.user.id]
    );
    res.json({ favorites: rows });
  } catch (err) {
    console.error('GET /favorites error:', err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.post('/favorites/toggle', requireAuth, express.json(), async (req, res) => {
  try {
    const url = String((req.body && req.body.url) || '').trim().slice(0, 500);
    if (!url) { res.status(400).json({ error: 'no_url' }); return; }
    const name = String((req.body && req.body.name) || '').trim().slice(0, 200);
    const img = String((req.body && req.body.img) || '').trim().slice(0, 500);
    const price = String((req.body && req.body.price) || '').trim().slice(0, 50);

    const existing = await pool.query('SELECT id FROM favorites WHERE user_id = $1 AND url = $2', [req.user.id, url]);
    if (existing.rows.length) {
      await pool.query('DELETE FROM favorites WHERE id = $1', [existing.rows[0].id]);
      res.json({ favorited: false });
      return;
    }
    const { rows } = await pool.query(
      'INSERT INTO favorites (user_id, name, img, price, url) VALUES ($1, $2, $3, $4, $5) RETURNING id',
      [req.user.id, name, img, price, url]
    );
    res.json({ favorited: true, id: rows[0].id });
  } catch (err) {
    console.error('POST /favorites/toggle error:', err);
    res.status(500).json({ error: 'server_error' });
  }
});

app.delete('/favorites/:id', requireAuth, async (req, res) => {
  try {
    const { rows } = await pool.query(
      'DELETE FROM favorites WHERE id = $1 AND user_id = $2 RETURNING id',
      [req.params.id, req.user.id]
    );
    if (!rows.length) { res.status(404).json({ error: 'not_found' }); return; }
    res.json({ ok: true });
  } catch (err) {
    console.error('DELETE /favorites/:id error:', err);
    res.status(500).json({ error: 'server_error' });
  }
});

// Включение/выключение публичной ссылки «Поделиться» для сохранённого дизайна.
// Код генерируется один раз и хранится, пока доступ не выключат — выключение
// просто обнуляет share_code, старая ссылка перестаёт работать.
app.post('/generations/:id/share', requireAuth, express.json(), async (req, res) => {
  try {
    const enabled = !!(req.body && req.body.enabled);
    if (!enabled) {
      const { rows } = await pool.query(
        'UPDATE generations SET share_code = NULL WHERE id = $1 AND user_id = $2 RETURNING id',
        [req.params.id, req.user.id]
      );
      if (!rows.length) { res.status(404).json({ error: 'not_found' }); return; }
      res.json({ shareCode: null });
      return;
    }

    const existing = await pool.query('SELECT share_code FROM generations WHERE id = $1 AND user_id = $2', [req.params.id, req.user.id]);
    if (!existing.rows.length) { res.status(404).json({ error: 'not_found' }); return; }
    if (existing.rows[0].share_code) { res.json({ shareCode: existing.rows[0].share_code }); return; }

    let code = null;
    for (let attempt = 0; attempt < 5 && !code; attempt++) {
      const candidate = crypto.randomBytes(6).toString('base64url');
      try {
        await pool.query('UPDATE generations SET share_code = $1 WHERE id = $2', [candidate, req.params.id]);
        code = candidate;
      } catch (e) {
        if (e.code !== '23505') throw e;
      }
    }
    if (!code) { res.status(500).json({ error: 'server_error' }); return; }
    res.json({ shareCode: code });
  } catch (err) {
    console.error('generations/share error:', err);
    res.status(500).json({ error: 'server_error' });
  }
});

function escapeHtml(s) {
  return String(s || '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// Публичная страница дизайна — без авторизации, без исходного фото и без каких-либо
// данных пользователя: только итоговая картинка, товары и ссылка на создание своего дизайна.
// OG-теги заполняются здесь же на сервере, чтобы мессенджеры (Telegram/WhatsApp) показывали
// превью с самой картинкой — им нужна готовая HTML-страница, а не SPA с JS.
app.get('/d/:code', async (req, res) => {
  try {
    const { rows } = await pool.query(
      'SELECT image_url, furniture FROM generations WHERE share_code = $1',
      [req.params.code]
    );
    if (!rows.length) {
      res.status(404).send('<!doctype html><html lang="ru"><head><meta charset="utf-8"><title>Дизайн не найден — Room Factory</title></head><body style="font-family:Arial,sans-serif;max-width:480px;margin:80px auto;text-align:center;color:#1a1208"><p>Эта ссылка больше не активна.</p><p><a href="https://room-factory.ru/">На главную Room Factory</a></p></body></html>');
      return;
    }
    const gen = rows[0];
    const furniture = Array.isArray(gen.furniture) ? gen.furniture : (gen.furniture ? JSON.parse(gen.furniture) : []);
    const total = furniture.reduce((sum, p) => sum + (parseInt(String(p.price || '').replace(/[^\d]/g, ''), 10) || 0), 0);
    const pageUrl = 'https://room-factory.ru/d/' + encodeURIComponent(req.params.code);
    const description = 'Посмотрите, какой интерьер получился в Room Factory 👀';

    const productsHtml = furniture.map(p =>
      '<a class="card" href="' + escapeHtml(p.url || '#') + '" target="_blank" rel="noopener">' +
        '<img src="' + escapeHtml(p.img || '') + '" alt="' + escapeHtml(p.name || '') + '" loading="lazy">' +
        '<div class="card-info"><div class="card-name">' + escapeHtml(p.name || '') + '</div><div class="card-price">' + escapeHtml(p.price || '') + '</div></div>' +
      '</a>'
    ).join('');

    res.send(`<!doctype html><html lang="ru"><head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Дизайн интерьера — Room Factory</title>
<meta name="robots" content="noindex">
<meta property="og:title" content="Room Factory">
<meta property="og:description" content="${escapeHtml(description)}">
<meta property="og:image" content="${escapeHtml(gen.image_url)}">
<meta property="og:url" content="${escapeHtml(pageUrl)}">
<meta property="og:type" content="website">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="Room Factory">
<meta name="twitter:description" content="${escapeHtml(description)}">
<meta name="twitter:image" content="${escapeHtml(gen.image_url)}">
<style>
body{margin:0;background:#f5f2ed;color:#1a1208;font-family:Inter,Arial,sans-serif}
.wrap{max-width:720px;margin:0 auto;padding:24px 20px 56px}
.brand{font-weight:800;letter-spacing:2px;text-transform:uppercase;font-size:13px;color:#b48c5a;margin-bottom:20px}
img.hero{width:100%;border-radius:12px;display:block;margin-bottom:20px}
.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin-bottom:16px}
.card{display:block;text-decoration:none;background:#faf7f2;border:1px solid rgba(42,34,24,0.1);border-radius:8px;overflow:hidden}
.card img{width:100%;aspect-ratio:1/1;object-fit:cover;display:block;background:#eee8df}
.card-info{padding:8px}
.card-name{font-size:10px;color:#1a1208;line-height:1.3;margin-bottom:4px}
.card-price{font-size:11px;font-weight:700;color:#b48c5a}
.total{display:flex;justify-content:space-between;align-items:center;padding:14px 16px;background:#2d2318;color:#f5f2ed;border-radius:8px;margin-bottom:28px}
.total strong{font-size:18px;color:#d4ad7a}
.cta{display:block;text-align:center;background:#b48c5a;color:#fff;text-decoration:none;padding:16px;border-radius:8px;font-weight:700;letter-spacing:1px;text-transform:uppercase;font-size:13px}
@media (max-width:480px){.grid{grid-template-columns:repeat(2,1fr)}}
</style>
</head><body>
<div class="wrap">
  <div class="brand">Room Factory</div>
  <img class="hero" src="${escapeHtml(gen.image_url)}" alt="Дизайн интерьера">
  ${furniture.length ? '<div class="grid">' + productsHtml + '</div>' : ''}
  ${total ? '<div class="total"><span>Смета покупки</span><strong>' + total.toLocaleString('ru-RU') + ' ₽</strong></div>' : ''}
  <a class="cta" href="https://room-factory.ru/">Создать свой дизайн</a>
</div>
</body></html>`);
  } catch (err) {
    console.error('GET /d/:code error:', err);
    res.status(500).send('Server error');
  }
});

// ===================================================================
// Анкета «Стать партнёром» на /business.html — заявки мебельных магазинов.
// Своя валидация на бэке, honeypot-поле и лимит 3 заявки/час с одного IP
// (через общий rateLimited/authRateLimit выше) — без капч и сторонних форм.
// Письмо о заявке идёт через sendMail (Unisender HTTPS API, см. выше) —
// Timeweb App Platform блокирует исходящий SMTP, поэтому не напрямую SMTP.
// ===================================================================
const PARTNER_CONSENT_VERSION = '2026-12-01';

function normalizePhoneDigits(phone) {
  return String(phone || '').replace(/\D/g, '');
}

app.post('/partner-requests', authRateLimit('partner-request', 3, 60 * 60 * 1000), express.json(), async (req, res) => {
  try {
    const body = req.body || {};
    // Honeypot: невидимое для людей поле формы. Если заполнено — это бот;
    // отвечаем "успехом", чтобы не подсказывать боту, но ничего не сохраняем.
    if (String(body.website || '').trim()) { res.json({ ok: true }); return; }

    const company = String(body.company || '').trim().slice(0, 200);
    const name = String(body.name || '').trim().slice(0, 200);
    const phoneDigits = normalizePhoneDigits(body.phone);
    const telegram = String(body.telegram || '').trim().slice(0, 100);
    const comment = String(body.comment || '').trim().slice(0, 2000);
    const consent = body.consent === true;

    if (!company || !name) { res.status(400).json({ error: 'missing_fields' }); return; }
    if (phoneDigits.length !== 11 || !/^[78]/.test(phoneDigits)) {
      res.status(400).json({ error: 'invalid_phone' }); return;
    }
    if (!consent) { res.status(400).json({ error: 'consent_required' }); return; }

    const phone = '+7' + phoneDigits.slice(1);

    await pool.query(
      `INSERT INTO partner_requests (company, name, phone, telegram, comment, consent_at, consent_version, status)
       VALUES ($1, $2, $3, $4, $5, now(), $6, 'new')`,
      [company, name, phone, telegram || null, comment || null, PARTNER_CONSENT_VERSION]
    );

    try {
      await sendMail(
        'center@room-factory.ru',
        'Новая заявка: ' + company,
        'Компания: ' + company + '\n' +
        'Имя: ' + name + '\n' +
        'Телефон: ' + phone + '\n' +
        'Telegram: ' + (telegram || '—') + '\n' +
        'Комментарий: ' + (comment || '—')
      );
    } catch (e) {
      console.error('Не удалось отправить письмо о новой заявке партнёра:', e);
    }

    res.json({ ok: true });
  } catch (err) {
    console.error('POST /partner-requests error:', err);
    res.status(500).json({ error: 'server_error' });
  }
});

// Автоудаление заявок партнёров старше 1 года — проверка раз в сутки.
async function cleanupOldPartnerRequests() {
  try {
    await pool.query("DELETE FROM partner_requests WHERE created_at < now() - interval '1 year'");
  } catch (e) {
    console.error('Ошибка автоудаления старых заявок партнёров:', e);
  }
}
setInterval(cleanupOldPartnerRequests, 24 * 60 * 60 * 1000).unref();
cleanupOldPartnerRequests();

// Выгрузка заявок партнёров в Excel прямо с сервера — без прямого доступа к БД
// снаружи. Открывается в браузере по ссылке с секретным токеном (ADMIN_EXPORT_TOKEN
// в переменных окружения на Timeweb), сервер сам собирает актуальный .xlsx из базы.
const ADMIN_EXPORT_TOKEN = process.env.ADMIN_EXPORT_TOKEN;
app.get('/admin/partner-requests.xlsx', async (req, res) => {
  if (!ADMIN_EXPORT_TOKEN) { res.status(503).send('ADMIN_EXPORT_TOKEN не задан на сервере'); return; }
  if (req.query.token !== ADMIN_EXPORT_TOKEN) { res.status(403).send('Неверный токен'); return; }
  try {
    const { rows } = await pool.query(
      'SELECT id, created_at, company, name, phone, telegram, comment, consent_at, consent_version, status FROM partner_requests ORDER BY created_at DESC'
    );
    const sheetRows = rows.map((r) => ({
      'ID': r.id,
      'Дата заявки': r.created_at ? new Date(r.created_at).toLocaleString('ru-RU') : '',
      'Компания': r.company,
      'Имя': r.name,
      'Телефон': r.phone,
      'Telegram': r.telegram || '',
      'Комментарий': r.comment || '',
      'Согласие от': r.consent_at ? new Date(r.consent_at).toLocaleString('ru-RU') : '',
      'Версия согласия': r.consent_version,
      'Статус': r.status
    }));
    const sheet = XLSX.utils.json_to_sheet(sheetRows);
    sheet['!cols'] = [
      { wch: 6 }, { wch: 18 }, { wch: 24 }, { wch: 18 }, { wch: 16 },
      { wch: 18 }, { wch: 40 }, { wch: 18 }, { wch: 14 }, { wch: 10 }
    ];
    const book = XLSX.utils.book_new();
    XLSX.utils.book_append_sheet(book, sheet, 'Заявки');
    const buffer = XLSX.write(book, { type: 'buffer', bookType: 'xlsx' });
    res.set('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    res.set('Content-Disposition', 'attachment; filename="partner-requests.xlsx"');
    res.send(buffer);
  } catch (err) {
    console.error('GET /admin/partner-requests.xlsx error:', err);
    res.status(500).send('Ошибка выгрузки');
  }
});

app.get('/', (req, res) => res.send('Room Factory GigaChat + Gemini proxy is running'));

// Отписка от рекламных рассылок по ссылке из письма — без входа в аккаунт.
// Ссылка содержит email и подписанный HMAC-токен (см. unsubscribeLink выше),
// поэтому отписать можно только владельца конкретного адреса, а не любой email.
app.get('/unsubscribe', async (req, res) => {
  res.set('Content-Type', 'text/html; charset=utf-8');
  const email = String(req.query.email || '').trim().toLowerCase();
  const token = String(req.query.token || '');
  if (!email || !token || token !== unsubscribeToken(email)) {
    res.status(400).send('<!doctype html><html lang="ru"><head><meta charset="utf-8"><title>Ссылка недействительна — Room Factory</title></head><body style="font-family:Arial,sans-serif;max-width:480px;margin:80px auto;text-align:center;color:#1a1208"><p>Ссылка для отписки недействительна или повреждена. Напишите на center@room-factory.ru, чтобы отписаться вручную.</p></body></html>');
    return;
  }
  try {
    await pool.query('UPDATE users SET marketing_consent = FALSE WHERE email = $1', [email]);
  } catch (e) {
    console.error('Не удалось выполнить отписку:', email, e);
  }
  res.send('<!doctype html><html lang="ru"><head><meta charset="utf-8"><title>Вы отписаны — Room Factory</title></head><body style="font-family:Arial,sans-serif;max-width:480px;margin:80px auto;text-align:center;color:#1a1208"><p>Вы отписаны от рекламных и информационных рассылок Room Factory.</p><p style="color:#8a7a66;font-size:13px">Служебные письма — код подтверждения, сброс пароля, статус подписки — продолжат приходить, они не относятся к рекламе.</p></body></html>');
});

// Письмо-напоминание тем, кто зарегистрировался и подтвердил почту, но ни разу
// не пробовал сервис. Уходит один раз, примерно через REENGAGEMENT_DAYS дней после
// регистрации. Нужны колонки users.created_at и users.reengagement_sent_at —
// см. инструкцию для добавления через Adminer. Если колонок нет, функция просто
// упадёт с ошибкой в лог при каждой проверке и ничего не отправит — на остальную
// работу сайта это не влияет.
const REENGAGEMENT_DAYS = parseInt(process.env.REENGAGEMENT_DAYS || '7', 10);
async function sendReengagementEmails() {
  try {
    const { rows } = await pool.query(
      `SELECT id, email FROM users
       WHERE email_verified = TRUE
         AND generations_used = 0
         AND reengagement_sent_at IS NULL
         AND marketing_consent = TRUE
         AND created_at <= now() - ($1 || ' days')::interval
         AND created_at > now() - ($1 || ' days')::interval - interval '1 day'`,
      [String(REENGAGEMENT_DAYS)]
    );
    for (const u of rows) {
      try {
        await sendMarketingMail(
          u.email,
          'Попробуйте создать дизайн за 1 минуту',
          'Здравствуйте!\n\n' +
          'Вы зарегистрировались на Room Factory, но ещё не пробовали создать дизайн комнаты.\n\n' +
          'Загрузите одно фото своей комнаты — и примерно за 1 минуту получите готовый вариант интерьера с подбором мебели из каталога: https://room-factory.ru'
        );
        await pool.query('UPDATE users SET reengagement_sent_at = now() WHERE id = $1', [u.id]);
      } catch (e) {
        console.error('Не удалось отправить письмо-напоминание:', u.email, e);
      }
    }
  } catch (e) {
    console.error('Ошибка выборки пользователей для письма-напоминания (проверьте колонки users.created_at / users.reengagement_sent_at):', e);
  }
}
setInterval(sendReengagementEmails, 60 * 60 * 1000).unref();
sendReengagementEmails();

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log('listening on port ' + PORT));
