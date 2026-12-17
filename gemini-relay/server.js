// Отдельный маленький сервис — остаётся на Render (или другом зарубежном хостинге),
// потому что Gemini может не принимать запросы с российских IP. Это единственная
// часть системы, которая обращается к Google. Сюда попадают ТОЛЬКО уже обезличенные
// данные: фото без EXIF, без людей/документов (проверено на основном сервере до
// отправки сюда), текстовый промпт и публичные ссылки на фото мебели из каталога.
// Никакие email, ID пользователя, IP или токены сессии сюда не передаются и не
// пересылаются в Gemini — так же, как было устроено раньше в едином server.js.
const express = require('express');
const dns = require('dns');
const { GoogleGenAI } = require('@google/genai');

dns.setDefaultResultOrder('ipv4first');

const app = express();
app.use(express.json({ limit: '40mb' }));

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
});

// Общий секрет между основным сервером (Timeweb) и этим relay — чтобы его не мог
// дёргать никто посторонний, кто узнает адрес. Задаётся переменной окружения
// RELAY_SHARED_SECRET одинаково на Timeweb и на Render.
const RELAY_SHARED_SECRET = process.env.RELAY_SHARED_SECRET;
function requireSharedSecret(req, res, next) {
  if (!RELAY_SHARED_SECRET || req.get('X-Relay-Secret') !== RELAY_SHARED_SECRET) {
    res.status(401).json({ error: 'unauthorized' });
    return;
  }
  next();
}

const GEMINI_API_KEY = process.env.GEMINI_API_KEY;
const GEMINI_MODEL = 'gemini-3.1-flash-image';

let geminiClient = null;
function getGeminiClient() {
  if (!GEMINI_API_KEY) throw new Error('GEMINI_API_KEY is not set on the relay');
  if (!geminiClient) geminiClient = new GoogleGenAI({ apiKey: GEMINI_API_KEY });
  return geminiClient;
}

function findGeminiImagePart(response) {
  const candidates = response.candidates || [];
  for (const c of candidates) {
    const parts = (c.content && c.content.parts) || [];
    for (const p of parts) {
      if (p.inlineData && p.inlineData.data) return p.inlineData;
    }
  }
  return null;
}

function sleep(ms) { return new Promise(resolve => setTimeout(resolve, ms)); }

async function generateWithGemini(promptText, images) {
  const client = getGeminiClient();
  const parts = [{ text: promptText }];
  images.forEach(img => {
    parts.push({ inlineData: { mimeType: img.mimetype || 'image/jpeg', data: img.buffer.toString('base64') } });
  });

  const maxAttempts = 5;
  let lastErr;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      const response = await client.models.generateContent({
        model: GEMINI_MODEL,
        contents: [{ role: 'user', parts }]
      });
      const part = findGeminiImagePart(response);
      if (!part) throw new Error('no image in gemini response: ' + JSON.stringify(response).slice(0, 800));
      return { buffer: Buffer.from(part.data, 'base64'), mimeType: part.mimeType || 'image/jpeg' };
    } catch (err) {
      lastErr = err;
      const status = err && err.status;
      const retryable = status === 503 || status === 429 || status === 500;
      if (!retryable || attempt === maxAttempts) throw err;
      await sleep(attempt * 3000);
    }
  }
  throw lastErr;
}

// Та же бело-список хостов, что был на основном сервере — фото мебели только с этого CDN.
const ALLOWED_IMAGE_HOSTS = ['avatars.mds.yandex.net', 'static.tildacdn.com'];

function isAllowedImageUrl(url) {
  try {
    const u = new URL(url);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return false;
    return ALLOWED_IMAGE_HOSTS.includes(u.hostname.toLowerCase());
  } catch (e) {
    return false;
  }
}

async function fetchImageAsPart(url) {
  if (!isAllowedImageUrl(url)) return null;
  try {
    const resp = await fetch(url, { redirect: 'error' });
    if (!resp.ok) return null;
    const mimetype = resp.headers.get('content-type') || 'image/jpeg';
    const buffer = Buffer.from(await resp.arrayBuffer());
    return { buffer, mimetype };
  } catch (e) {
    return null;
  }
}

async function fetchReferenceParts(referenceUrls, limit) {
  const urls = (Array.isArray(referenceUrls) ? referenceUrls : []).slice(0, limit);
  const results = await Promise.all(urls.map(fetchImageAsPart));
  const parts = results.filter(Boolean);
  const origIndex = results.map((p, i) => (p ? i : -1)).filter(i => i >= 0);
  return { parts, origIndex };
}

const VERIFY_MODELS = [process.env.GEMINI_VERIFY_MODEL, 'gemini-3.8-flash', 'gemini-3.5-flash', 'gemini-2.5-flash', GEMINI_MODEL].filter(Boolean);
const badVerifyModels = new Set();
let goodVerifyModel = null;
function verifyModelOrder() {
  const list = VERIFY_MODELS.filter(m => !badVerifyModels.has(m));
  return goodVerifyModel && list.includes(goodVerifyModel) ? [goodVerifyModel].concat(list.filter(m => m !== goodVerifyModel)) : list;
}

function geminiResponseText(response) {
  const candidates = response.candidates || [];
  let out = '';
  for (const c of candidates) {
    const parts = (c.content && c.content.parts) || [];
    for (const p of parts) if (typeof p.text === 'string') out += p.text;
  }
  return out;
}

// Подсказка про способ установки: потолочные светильники вешаем на потолок, настенные вещи — на стену, а не ставим на пол.
function mountHint(name) {
  const n = String(name || '').toLowerCase();
  if (/люстр|потолоч|подвесн|накладн/.test(n)) return ' (ceiling-mounted: it MUST hang from the ceiling, never stand on the floor or furniture)';
  if (/(^|\s)бра(\s|$)|настенн|навесн|вешалк|полка/.test(n)) return ' (wall-mounted: it MUST be fixed on the wall)';
  if (/торшер|напольн/.test(n)) return ' (floor lamp: stands on the floor)';
  if (/зеркал/.test(n)) return ' (mirror: hang it on the wall or lean it against the wall)';
  return '';
}

async function inspectResult(resultImage, referenceParts, palette, userComment, opts) {
  opts = opts || {};
  const client = getGeminiClient();
  const parts = [{ text: 'The first image is a photo of a designed room.' + (referenceParts.length ? ' After it come ' + referenceParts.length + ' numbered product photos from a furniture catalog.' : '') }];
  parts.push({ inlineData: { mimeType: resultImage.mimetype || 'image/jpeg', data: resultImage.buffer.toString('base64') } });
  referenceParts.forEach((img, i) => {
    parts.push({ text: 'Product ' + (i + 1) + ':' });
    parts.push({ inlineData: { mimeType: img.mimetype || 'image/jpeg', data: img.buffer.toString('base64') } });
  });
  if (opts.original) {
    parts.push({ text: 'Original room photo before the redesign (for Task 6 and Task 9):' });
    parts.push({ inlineData: { mimeType: opts.original.mimetype || 'image/jpeg', data: opts.original.buffer.toString('base64') } });
  }
  parts.push({ text: 'Task 1: which of the numbered products appear in the designed room photo? A product counts if an item of the same type and a similar color is visible; the exact design may differ slightly. If there are no products, use an empty list. ' +
    'Task 2: does the room photo contain a clear physical or realism defect' + (referenceParts.length ? ', including any numbered product that is clearly missing from the room' : '') + ', for example a ceiling light, chandelier or pendant lamp standing on the floor or on furniture, furniture floating in the air or at the wrong scale for the room, a television floating in mid-air or hanging only on visible cables with no wall or stand support, a wall-mounted item lying on the floor, or a clearly deformed object' + (referenceParts.length ? ', or any piece of FURNITURE that is NOT one of the numbered products (for example an extra wardrobe, shelf, table, bed or sofa; plants, flowers, pictures, books, candles, cushions, curtains and decorative lamps are allowed decor)' : '') + '? ' +
    (palette ? 'Task 3: the requested color palette is: ' + palette + '. Do the walls, textiles or decor clearly violate this palette? The numbered catalog products are exempt — they must keep their own original colors. If yes, treat it as a defect and name the offending items and colors. ' : '') +
    (referenceParts.length ? 'Task 8: is any numbered product drawn in a clearly different color or wood tone than in its product photo (for example a dark brown wenge shelf drawn grey or white)? If yes, treat it as a defect and say which product must keep which original color. ' : '') +
    'Task 7: does the room photo contain any text, caption, logo, brand name, watermark, price, color swatch circles or other infographic overlay copied from a product photo (a small "RF" mark in a corner is allowed)? If yes, treat it as a defect and describe it. ' +
    'Task 5: if this room is clearly NOT a bathroom (for example a bedroom, living room, children\'s room, office or hallway), does it contain a washbasin, sink, toilet, bathtub, shower or bathroom vanity? If yes, treat it as a defect and name the item. ' +
    (opts.mode === 'decor' && opts.original ? 'Task 6: the LAST image is the original room photo before the redesign. The user chose "furniture and decor only": compare the wall color or wallpaper, the floor covering and the ceiling of the designed room with the original. If any of them clearly changed (different wall color or wallpaper, different floor material or color), treat it as a defect and say what changed. ' : '') +
    (opts.original ? 'Task 9: compare the designed room with the LAST image (the original room photo). Are the windows, doors, walls, corners, ceiling shape, room proportions or the camera viewpoint clearly different (a window or door added, removed, moved or resized, a wall moved or removed, the room made bigger or smaller, a different angle or crop)? Changes of furniture, decor, textiles, wall color, floor and ceiling finish are allowed. If the layout changed, treat it as a defect and say what changed. ' : '') +
    (userComment ? 'Task 4: the user specifically requested: "' + userComment + '". Does the room clearly fail to follow this request (for example a requested item is missing, or the wrong item was added instead)? If yes, treat it as a defect and say exactly what is missing or wrong. ' : '') +
    'Answer with ONLY a JSON object like {"products":[1,3],"defect":null}. Put a short English sentence in "defect" only for a clear defect, palette violation or unmet user request, otherwise null.' });
  for (const model of verifyModelOrder()) {
    try {
      const response = await client.models.generateContent({ model, contents: [{ role: 'user', parts }] });
      const text = geminiResponseText(response);
      const m = text.match(/\{[\s\S]*\}/);
      if (m) {
        const obj = JSON.parse(m[0]);
        const list = Array.isArray(obj.products) ? obj.products.filter(n => Number.isInteger(n) && n >= 1 && n <= referenceParts.length).map(n => n - 1) : null;
        const defect = typeof obj.defect === 'string' && obj.defect.trim() ? obj.defect.trim().slice(0, 200) : null;
        goodVerifyModel = model;
        return { matched: referenceParts.length ? list : null, defect };
      }
    } catch (e) {
      console.error('inspect failed with model ' + model + ':', e && e.message);
      if (e && (e.status === 404 || /NOT_FOUND|no longer available/i.test(String(e.message || '')))) badVerifyModels.add(model);
    }
  }
  return null;
}

async function generateChecked(promptText, images, referenceParts, palette, userComment, opts) {
  let gen = await generateWithGemini(promptText, images);
  let info = await inspectResult({ buffer: gen.buffer, mimetype: gen.mimeType }, referenceParts, palette, userComment, opts);
  if (info && info.defect) {
    console.log('defect found, regenerating once:', info.defect);
    try {
      const retry = await generateWithGemini(promptText + ' IMPORTANT: the previous attempt had this defect, fix it this time: ' + info.defect + '. Keep every window, door, wall and the camera angle exactly as in the original photo. Ceiling lights always hang from the ceiling, all furniture stands naturally on the floor at the correct scale, and any television is either flush on the wall or resting on a stand — never floating on cables.', images);
      const info2 = await inspectResult({ buffer: retry.buffer, mimetype: retry.mimeType }, referenceParts, palette, userComment, opts);
      gen = retry; info = info2;
    } catch (e) {
      console.error('regeneration failed, keeping first result:', e && e.message);
    }
  }
  return { buffer: gen.buffer, mimeType: gen.mimeType, matched: info ? info.matched : null };
}

// Жёсткие правила для запроса к ИИ: мебель только из присланных фото каталога, ничего придуманного, гамма обязательна.
// Требуем ОСМЫСЛЕННУЮ расстановку, как у дизайнера, а не разброс мебели по комнате наугад.
const LAYOUT_RULES = 'LAYOUT IS FIXED, this rule overrides everything else: the result must be the same photo of the same room from exactly the same camera position, height, lens and framing. Every window, door, wall, corner, niche, radiator, beam, column and the ceiling shape stay exactly where they are, with the same size and proportions. Never add, remove, move, widen or narrow a window, door or wall, never open up, extend or shrink the room, never change the perspective or crop. Only furniture, decor, textiles and (when allowed) wall, floor and ceiling finishes change. ';
const DECOR_RULES = 'Make the room feel finished, beautiful and lived-in, as in a professional interior magazine shoot: besides the catalog furniture, ADD tasteful non-furniture decor that fits the style and the room — leafy plants and flowers in pots or vases, framed pictures and posters on the walls, a few books and decorative objects, candles, cushions and throws, curtains, and small decorative lamps (table lamp, floor lamp, pendant light) with warm light. Do not leave walls bare or surfaces empty, but do not clutter either: 3 to 6 well-chosen decor touches that follow the requested style and palette. Decor never replaces or duplicates the catalog furniture and never includes extra sofas, beds, tables, chairs, wardrobes or shelving units. ';
const FURNITURE_ARRANGEMENT_RULES = 'Arrange the furniture the way a professional interior designer would, never scattered or random: ' +
  'group pieces into clear functional zones that make sense for this room (for example a seating group facing a shared focal point such as the TV, a coffee table or a window; a bed centered against its main wall with nightstands symmetrically on both sides; a dining or work area kept separate from the seating area). ' +
  'Keep a clear, unobstructed walking path from the door to the rest of the room and between the main zones — do not block doorways, windows or walkways with furniture. ' +
  'Large pieces (sofas, beds, wardrobes, dining tables) anchor the room against walls or in natural zones; do not place them floating awkwardly in the middle of open floor space or bunched together in one corner while the rest of the room is empty. ' +
  'Balance visual weight across the room instead of crowding every piece on one side, and keep spacing between furniture pieces realistic and consistent, as in a real lived-in, professionally arranged room. ' +
  'The whole room must look like one harmonious, polished, magazine-quality interior photo: every piece of furniture and decor should share a coherent sense of style, finish and proportion with the rest of the room, not look like unrelated items placed next to each other — if a piece\'s finish or shape clashes with the overall look, adapt its color to the palette while keeping the result elegant and cohesive.';

function buildStrictRules(refCount, palette) {
  if (!refCount) return '';
  return 'ABSOLUTE FURNITURE RULE, it overrides every other instruction except the user\'s own written request: the ONLY furniture allowed in the final room is exactly the ' + refCount + ' catalog products shown in the last ' + refCount + ' reference photos. ' +
    'Reproduce every one of them faithfully and place them naturally in the room. ' +
    'Do NOT invent, imagine, add, copy or substitute ANY other furniture or lighting: no extra or built-in wardrobes or closets, no additional sofas, beds, armchairs, tables, desks, chairs, nightstands, dressers, shelves, shelving units or TV stands. ' +
    'Remove all furniture that is in the original room photo (including wardrobes and shelves), unless the user\'s own written request says to keep it. ' +
    'If the room would need an item that is not among the reference products, leave that place empty. ' +
    'You may add only non-furniture decor: wall paint or wallpaper, curtains, plants and flowers, vases, pictures and posters, books, candles, cushions and blankets, and decorative lamps (table lamp, floor lamp, pendant light); a rug only if a rug is among the reference products.' +
    (palette ? ' MANDATORY color palette for the walls, textiles and decor: ' + palette + '. Do not use colors outside this palette for them. Catalog products always keep their own exact original colors and are never recolored.' : '');
}

// Проверка загруженного фото перед генерацией: это должна быть пустая или обставленная комната,
// без людей и частей тела в кадре, без документов, экранов с личными данными и именных табличек/дипломов.
// Если проверка сама не удалась (сбой модели) — пропускаем фото (fail-open), чтобы не блокировать пользователей зря.
async function checkRoomPhoto(buffer, mimetype) {
  const client = getGeminiClient();
  const parts = [
    { text: 'You are a content and privacy filter for an interior-design app. The image must be a photo of an empty or furnished room interior (walls, floor, furniture) suitable for redesign, with nothing in it that could identify a real person. ' +
      'Reject it if ANY of these appear in the room: ' +
      '(1) a real person or a visible human body part (face, hand, arm, leg, etc.); ' +
      '(2) a document with legible text (passport, ID, certificate, contract, utility bill, letter); ' +
      '(3) a screen (phone, computer, TV) showing legible personal content such as messages, photos of people or an account/profile; ' +
      '(4) a personal photograph or portrait of a real person (a family photo, a selfie print, a portrait print) displayed in a frame, on a shelf or on a table — this is different from generic wall art/posters/paintings/abstract or stock photography, which are normal decor and are allowed; ' +
      '(5) a nameplate, personalized diploma, certificate, award or badge showing a real person\'s name; ' +
      '(6) the image is clearly not a room/interior photo at all (e.g. a random object close-up, an outdoor scene, an animal). ' +
      'Answer with ONLY a JSON object: {"ok": true or false, "reason": "short reason in Russian, under 90 characters, explaining to the user what to fix, empty string if ok is true"}.' },
    { inlineData: { mimeType: mimetype || 'image/jpeg', data: buffer.toString('base64') } }
  ];
  for (const model of verifyModelOrder()) {
    try {
      const response = await client.models.generateContent({ model, contents: [{ role: 'user', parts }] });
      const text = geminiResponseText(response);
      const m = text.match(/\{[\s\S]*\}/);
      if (m) {
        const obj = JSON.parse(m[0]);
        goodVerifyModel = model;
        return { ok: obj.ok !== false, reason: typeof obj.reason === 'string' ? obj.reason.trim().slice(0, 200) : '' };
      }
    } catch (e) {
      console.error('room photo check failed with model ' + model + ':', e && e.message);
      if (e && (e.status === 404 || /NOT_FOUND|no longer available/i.test(String(e.message || '')))) badVerifyModels.add(model);
    }
  }
  return { ok: true, reason: '' };
}

// Проверка фото-образца мебели, которое пользователь может прикрепить отдельно к комментарию
// ("точно такой диван, как на этом фото") — в отличие от checkRoomPhoto, здесь не требуется,
// чтобы на фото была именно комната: это может быть один предмет мебели крупным планом.
// Проверяем только на людей/документы/личные данные.
async function checkReferencePhoto(buffer, mimetype) {
  const client = getGeminiClient();
  const parts = [
    { text: 'You are a content and privacy filter for an interior-design app. This photo is a reference image of a furniture or decor item (or any other everyday object) supplied by a user, with nothing in it that could identify a real person. ' +
      'Reject it if ANY of these appear in the photo: ' +
      '(1) a real person or a visible human body part (face, hand, arm, leg, etc.); ' +
      '(2) a document with legible text (passport, ID, certificate, contract, utility bill, letter); ' +
      '(3) a screen (phone, computer, TV) showing legible personal content such as messages, photos of people or an account/profile; ' +
      '(4) a personal photograph or portrait of a real person (a family photo, a selfie print, a portrait print) visible in the photo; ' +
      '(5) a nameplate, personalized diploma, certificate, award or badge showing a real person\'s name. ' +
      'Answer with ONLY a JSON object: {"ok": true or false, "reason": "short reason in Russian, under 90 characters, explaining to the user what to fix, empty string if ok is true"}.' },
    { inlineData: { mimeType: mimetype || 'image/jpeg', data: buffer.toString('base64') } }
  ];
  for (const model of verifyModelOrder()) {
    try {
      const response = await client.models.generateContent({ model, contents: [{ role: 'user', parts }] });
      const text = geminiResponseText(response);
      const m = text.match(/\{[\s\S]*\}/);
      if (m) {
        const obj = JSON.parse(m[0]);
        goodVerifyModel = model;
        return { ok: obj.ok !== false, reason: typeof obj.reason === 'string' ? obj.reason.trim().slice(0, 200) : '' };
      }
    } catch (e) {
      console.error('reference photo check failed with model ' + model + ':', e && e.message);
      if (e && (e.status === 404 || /NOT_FOUND|no longer available/i.test(String(e.message || '')))) badVerifyModels.add(model);
    }
  }
  return { ok: true, reason: '' };
}

const USER_REFERENCE_RULES ='Follow the user\'s instruction about this photo precisely: if they say they want exactly this item (for example "точно такой", "именно этот", "exactly this one"), reproduce it faithfully — same shape, same color, same material. If they ask for something similar, place a similar item of the same type and style instead. If their instruction says to change only this one item and keep everything else, do exactly that: modify only what this photo and instruction describe, and leave every other piece of furniture and decor in the room exactly as it is in the original room photo, unchanged.';

function b64ToBuf(img) {
  return { buffer: Buffer.from(img.data, 'base64'), mimetype: img.mimetype };
}

// Проверка одного фото (и главного, и всех фото квартиры) на людей/документы/т.п.
// Принимает уже EXIF-очищенное фото — очистка EXIF остаётся на основном сервере.
app.post('/check-photo', requireSharedSecret, async (req, res) => {
  try {
    const { image, mimetype } = req.body || {};
    if (!image) { res.status(400).json({ error: 'no image' }); return; }
    const result = await checkRoomPhoto(Buffer.from(image, 'base64'), mimetype);
    res.json(result);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: String(err.message || err) });
  }
});

app.post('/check-reference-photo', requireSharedSecret, async (req, res) => {
  try {
    const { image, mimetype } = req.body || {};
    if (!image) { res.status(400).json({ error: 'no image' }); return; }
    const result = await checkReferencePhoto(Buffer.from(image, 'base64'), mimetype);
    res.json(result);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: String(err.message || err) });
  }
});

// Обычная комната: req.body = { styleGuidance, userComment, palette, referenceImageUrls, referenceNames,
//   mainImage: {data, mimetype}, userRefImage: {data, mimetype} | null }
// Режим «Что меняем»: decor — только мебель и декор, отделка остаётся; full — полный ремонт.
function renovationModeText(mode) {
  if (mode === 'decor') return 'RENOVATION MODE: FURNITURE AND DECOR ONLY. This overrides any other instruction about walls, wallpaper, paint, flooring or ceiling: keep the existing wall finish (the same paint color or wallpaper), the same floor covering and the same ceiling exactly as in the original photo — same colors, same materials, same texture. Change only movable furniture, textiles, curtains, lamps and decor.';
  return 'RENOVATION MODE: FULL RENOVATION. Besides the new furniture, give the room a new finish that fits the style and palette: new wall paint or wallpaper, a new floor covering and a refreshed ceiling. Walls, windows, doors and the ceiling must stay in exactly the same positions and geometry — only their surface finish changes.';
}

app.post('/generate', requireSharedSecret, async (req, res) => {
  try {
    const body = req.body || {};
    const styleGuidance = body.styleGuidance || '';
    const userComment = String(body.userComment || '').trim();
    const palette = String(body.palette || '').slice(0, 200);
    const referenceUrls = Array.isArray(body.referenceImageUrls) ? body.referenceImageUrls : [];
    const refNames = Array.isArray(body.referenceNames) ? body.referenceNames : [];
    const { parts: referenceParts, origIndex: refOrigIndex } = await fetchReferenceParts(referenceUrls, 8);
    const refNamesText = referenceParts.length ? 'The last ' + referenceParts.length + ' reference photos, in order, are these catalog products: ' + refOrigIndex.map((o, i) => (i + 1) + ') ' + String(refNames[o] || 'product').slice(0, 120) + mountHint(refNames[o])).join('; ') + '. Reproduce each of them as shown. Ceiling lights, chandeliers and pendant lamps always hang from the ceiling; wall-mounted items are always on the wall; never place them on the floor.' : '';

    const mainImage = b64ToBuf(body.mainImage);
    const userRef = body.userRefImage ? b64ToBuf(body.userRefImage) : null;

    const fullPrompt = [
      'Redesign this exact room photo, using this style guidance as the general direction: ' + styleGuidance + '.',
      renovationModeText(body.renovationMode),
      'Catalog product photos are marketing images: take ONLY the furniture item itself from them. Never copy into the room any text, captions, prices, brand names or logos (for example "SkandyColor"), watermarks, color swatch circles, "available colors" labels, dimension arrows, badges or other infographic overlays — the final image must contain no text or overlays at all.',
      'Room-type rule, follow it strictly: bathroom fixtures (washbasin, sink, vanity unit with a sink, toilet, bathtub, shower, washing machine) may appear ONLY if this room is a bathroom; in a kitchen a sink may appear only built into the kitchen countertop. Never place any washbasin, sink, toilet, bathtub or shower in a bedroom, living room, children\'s room, home office or hallway, and never use bathroom furniture there.',
      'Keep the exact same room layout, walls, windows, doors, floor and ceiling, proportions and camera angle as in the original photo — only change the furniture, decor, materials and colors. Do not extend, widen or reveal any part of the room that is not visible in the original photo — if the photo shows only a corner or a partial view of the room, the result must show that exact same corner or partial view, with the exact same crop and framing, not a wider or different part of the room. Do not invent walls, windows, doors, floor or ceiling area that are not already visible in the original photo.',
      userComment ? ('THE MOST IMPORTANT INSTRUCTION, follow it exactly and let it override anything below that conflicts with it: the user wrote this specific request: "' + userComment + '". If this request names or implies specific furniture or changes to keep, make, or avoid, follow it precisely. Only the items that this request explicitly asks to keep stay as they are in the original room photo.'
        + (referenceParts.length ? ' Every other piece of furniture from the original photo is removed and replaced by the catalog products from the reference photos.' : ' Every other piece of furniture that already exists in the original room photo stays exactly as it is — do not remove, replace or invent any other furniture; only fulfill this specific request, adding or changing just what it asks for, matching the chosen style.')) : '',
      userRef ? 'An additional reference photo was supplied by the user, showing the exact item related to their request above. ' + USER_REFERENCE_RULES : '',
      referenceParts.length ? (userComment
        ? 'The last ' + referenceParts.length + ' reference photo(s) show real furniture or decor products from the furniture catalog, matching the overall style. Use them only to style or furnish parts of the room that the user\'s request above does not already cover or ask to keep — never use them to replace or remove anything the user asked to keep unchanged.'
        : 'Each of the last ' + referenceParts.length + ' reference photo(s) shows a real furniture or decor product (sofa, chair, bed, table, wardrobe, shelf, lamp, rug, etc.) from the furniture catalog that must appear in the redesigned room, placed appropriately for its type and matching its exact appearance (shape, material, color) as closely as possible. Every reference item should be included — do not skip any of them. All the main furniture pieces (sofas, beds, wardrobes, tables, chairs, storage units) must come strictly from these reference photos — do not invent or substitute any other furniture. You may add small atmospheric details not shown in the references, such as wallpaper or wall paint, curtains, books, notebooks, plants, cushions or other small decor — but keep these secondary and never let them replace or compete with the main reference furniture. Never add unrelated objects that were not in the original room photo and are not furniture or plain decor — no appliances, no pet items, no electronics, nothing that was not requested. Choose the wall color or wallpaper, floor tone and any added decor so they harmonize with the color palette of the reference furniture — do not use a wall color that clashes with it. The requested color palette is MANDATORY for walls, floor accents, textiles and decor. NEVER recolor any catalog product: every reference product keeps its exact original color, wood tone, finish and material exactly as in its photo (for example a wenge or dark brown shelf stays wenge or dark brown, never grey). Match the walls, textiles and decor to the furniture instead. Strictly avoid any saturated color that is not part of the palette.') : '',
      'This is the most important part regardless of the above: the final image must look like a single real, professionally staged room, not a collage of separate product photos pasted together, and it must obey real-world physics. Every piece of furniture must rest naturally and fully on the floor with correct, realistic scale relative to the room and to every other piece — no furniture may float, hover, lean unsupported, clip through walls or other objects, or be cut off. Every item that is normally mounted stays mounted exactly as in real life: ceiling lights and chandeliers hang from the ceiling, wall-mounted items are fixed to the wall, nothing wall-mounted rests on the floor. If a television appears anywhere in the scene, it must be either flush against the wall (no visible cables, no floating) or resting fully on a TV stand or console — never shown floating in mid-air on cables. Use one consistent light source, direction and color temperature for the whole scene, with matching shadows and reflections on every item, matching perspective and scale for every piece relative to the room and to each other, so the whole room reads as one coherent, cozy, believable photograph — not a set of furniture items placed next to each other.',
      LAYOUT_RULES,
      DECOR_RULES,
      FURNITURE_ARRANGEMENT_RULES,
      'Never add any people, human figures, silhouettes, hands, faces, pets, or personal photographs/portraits of people into the room — the result must show only the empty-of-people, staged interior itself.'
    ].filter(Boolean).join(' ');

    const images = [mainImage].concat(userRef ? [userRef] : []).concat(referenceParts);

    const { buffer, mimeType, matched } = await generateChecked(fullPrompt + ' ' + buildStrictRules(referenceParts.length, palette) + ' ' + refNamesText, images, referenceParts, palette, userComment, { mode: body.renovationMode, original: mainImage });
    res.json({ image: buffer.toString('base64'), mimeType, matched, refOrigIndex });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: String(err.message || err) });
  }
});

// Фото квартиры (несколько комнат): req.body = { room, budgetPrompt, userComment, referenceImageUrls,
//   referenceNames, mainImage, apartmentImages: [{data, mimetype}, ...], userRefImage }
app.post('/generate-apartment', requireSharedSecret, async (req, res) => {
  try {
    const body = req.body || {};
    const room = body.room || '';
    const budgetPrompt = body.budgetPrompt || '';
    const userComment = String(body.userComment || '').trim();
    const palette = '';
    const referenceUrls = Array.isArray(body.referenceImageUrls) ? body.referenceImageUrls : [];
    const refNames = Array.isArray(body.referenceNames) ? body.referenceNames : [];
    const { parts: referenceParts, origIndex: refOrigIndex } = await fetchReferenceParts(referenceUrls, 6);
    const refNamesText = referenceParts.length ? 'The last ' + referenceParts.length + ' reference photos, in order, are these catalog products: ' + refOrigIndex.map((o, i) => (i + 1) + ') ' + String(refNames[o] || 'product').slice(0, 120) + mountHint(refNames[o])).join('; ') + '. Reproduce each of them as shown. Ceiling lights, chandeliers and pendant lamps always hang from the ceiling; wall-mounted items are always on the wall; never place them on the floor.' : '';

    const targetImage = b64ToBuf(body.mainImage);
    const styleImages = (Array.isArray(body.apartmentImages) ? body.apartmentImages : []).map(b64ToBuf);
    const userRef = body.userRefImage ? b64ToBuf(body.userRefImage) : null;

    const fullPrompt = [
      'The first image is a photo of a room that needs a new interior design: ' + (room || 'a room') + '.',
      referenceParts.length ? (userComment
        ? 'The last ' + referenceParts.length + ' image(s) in this request each show one specific real furniture or decor product from the furniture catalog, matching the overall style. Use them for parts of the room that the user\'s request below does not already cover or ask to keep.'
        : 'This is the single most important instruction, follow it exactly: the last ' + referenceParts.length + ' image(s) in this request each show one specific real furniture or decor product from the furniture catalog. Every main furniture piece in the redesigned room (every sofa, bed, wardrobe, table, chair, storage unit) MUST be exactly that product — same silhouette, same exact color, same exact material and finish as shown in its reference photo, not a similar or reinterpreted version and not a different color. Do not substitute any of them with a different-colored or different-shaped piece. Include every one of these reference items somewhere in the room — do not skip any of them. The requested color palette is MANDATORY for walls, floor accents, textiles and decor. NEVER recolor any catalog product: every reference product keeps its exact original color, wood tone, finish and material exactly as in its photo (for example a wenge or dark brown shelf stays wenge or dark brown, never grey). Match the walls, textiles and decor to the furniture instead. Strictly avoid any saturated color that is not part of the palette.') : '',
      'The next ' + styleImages.length + ' image(s) (before the catalog product photos) show different rooms of the same apartment. Use them ONLY for the wall color or wallpaper, the flooring, the materials and the overall color palette of this home — reuse those exactly. Do NOT copy specific furniture pieces from these apartment photos, and do not let their mood override the exact furniture from the catalog reference photos.',
      userRef ? 'One more image, placed right after the apartment photos and before the catalog product photos, is a reference photo of a furniture or decor item supplied by the user, related to their request below. ' + USER_REFERENCE_RULES : '',
      userComment ? ('THE MOST IMPORTANT INSTRUCTION, follow it exactly and let it override anything above or below that conflicts with it: the user wrote this specific request: "' + userComment + '". If this request names or implies specific furniture or changes to keep, make, or avoid, follow it precisely. Only the items that this request explicitly asks to keep stay as they are in the original room photo.'
        + (referenceParts.length ? ' Every other piece of furniture from the original photo is removed and replaced by the catalog products from the reference photos.' : ' Every other piece of furniture that already exists in the original room photo stays exactly as it is — do not remove, replace or invent any other furniture; only fulfill this specific request, adding or changing just what it asks for, matching the chosen style.')) : '',
      'At a ' + (budgetPrompt || 'mid-range') + ' furniture budget.',
      renovationModeText(body.renovationMode),
      'Catalog product photos are marketing images: take ONLY the furniture item itself from them. Never copy into the room any text, captions, prices, brand names or logos (for example "SkandyColor"), watermarks, color swatch circles, "available colors" labels, dimension arrows, badges or other infographic overlays — the final image must contain no text or overlays at all.',
      'Room-type rule, follow it strictly: bathroom fixtures (washbasin, sink, vanity unit with a sink, toilet, bathtub, shower, washing machine) may appear ONLY if this room is a bathroom; in a kitchen a sink may appear only built into the kitchen countertop. Never place any washbasin, sink, toilet, bathtub or shower in a bedroom, living room, children\'s room, home office or hallway, and never use bathroom furniture there.',
      'Keep the exact same room layout, walls, windows, doors, floor and ceiling, proportions and camera angle as in the first photo — only change the furniture, decor, materials and colors. Do not extend, widen or reveal any part of the room that is not visible in the original photo — if the photo shows only a corner or a partial view of the room, the result must show that exact same corner or partial view, with the exact same crop and framing, not a wider or different part of the room. Do not invent walls, windows, doors, floor or ceiling area that are not already visible in the original photo.',
      'The final image must look like a single real, professionally staged room, not a collage of separate product photos pasted together, and it must obey real-world physics. Every piece of furniture must rest naturally and fully on the floor with correct, realistic scale relative to the room and to every other piece — no furniture may float, hover, lean unsupported, clip through walls or other objects, or be cut off. Every item that is normally mounted stays mounted exactly as in real life: ceiling lights and chandeliers hang from the ceiling, wall-mounted items are fixed to the wall, nothing wall-mounted rests on the floor. If a television appears anywhere in the scene, it must be either flush against the wall (no visible cables, no floating) or resting fully on a TV stand or console — never shown floating in mid-air on cables. Use one consistent light source, direction and color temperature for the whole scene, with matching shadows, perspective and scale, so the room reads as one coherent, believable photograph.',
      LAYOUT_RULES,
      DECOR_RULES,
      FURNITURE_ARRANGEMENT_RULES,
      'Never add any people, human figures, silhouettes, hands, faces, pets, or personal photographs/portraits of people into the room — the result must show only the empty-of-people, staged interior itself.',
      'Professional interior photography, photorealistic.'
    ].filter(Boolean).join(' ');

    const images = [targetImage].concat(styleImages).concat(userRef ? [userRef] : []).concat(referenceParts);

    const { buffer, mimeType, matched } = await generateChecked(fullPrompt + ' ' + buildStrictRules(referenceParts.length, palette) + ' ' + refNamesText, images, referenceParts, palette, userComment, { mode: body.renovationMode, original: targetImage });
    res.json({ image: buffer.toString('base64'), mimeType, matched, refOrigIndex });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: String(err.message || err) });
  }
});

// Замена одного предмета в уже готовом дизайне: req.body = { oldItemName, newItemImageUrl, newItemName,
//   mainImage: {data, mimetype} } — mainImage здесь это уже СГОТОВЫЙ результат (не исходное фото комнаты).
app.post('/replace-item', requireSharedSecret, async (req, res) => {
  try {
    const body = req.body || {};
    const oldItemName = String(body.oldItemName || 'this item').slice(0, 200);
    const newItemName = String(body.newItemName || 'the new product').slice(0, 200);
    const mainImage = b64ToBuf(body.mainImage);
    const { parts: referenceParts } = await fetchReferenceParts([body.newItemImageUrl], 1);
    if (!referenceParts.length) { res.status(400).json({ error: 'reference image unavailable' }); return; }

    const fullPrompt = [
      'The first image shows an already finished, professionally staged interior room photo.',
      'The second image shows one specific real furniture or decor product from a catalog: "' + newItemName + '".',
      'Replace ONLY the "' + oldItemName + '" that is currently visible in the room with this new product, matching its exact shape, color and material as shown in the second image.',
      'Do not change, move, restyle, resize or remove anything else in the room: every other piece of furniture, the walls, floor, ceiling, windows, doors, lighting, shadows and camera angle must stay exactly as they are in the first photo.',
      'Place the new item in the same location the old one occupied and at a correct, realistic scale for the room. It must rest naturally and fully on the floor, or be mounted exactly the way that type of product is mounted in real life (for example ceiling lights hang from the ceiling, wall-mounted items are fixed to the wall) — never floating, never cut off, never clipping through walls or other objects.',
      'The result must still look like a single real, professionally staged room, not a collage — keep the same light source, direction and color temperature as the first photo, with matching shadows and reflections on the new item.',
      'Never add any people, human figures, silhouettes, hands, faces, pets, or personal photographs/portraits of people into the room.'
    ].join(' ');

    const images = [mainImage].concat(referenceParts);
    const { buffer, mimeType } = await generateChecked(fullPrompt, images, referenceParts, '');
    res.json({ image: buffer.toString('base64'), mimeType });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: String(err.message || err) });
  }
});

app.get('/', (req, res) => res.send('Room Factory Gemini relay is running'));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log('gemini relay listening on port ' + PORT));
