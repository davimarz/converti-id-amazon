// Supabase Edge Function: prezzi-amazon
// Secrets richiesti (mai nel codice): AMAZON_ACCESS_KEY, AMAZON_SECRET_KEY
const ALLOWED_ORIGIN = 'https://davimarz.github.io';
const HOST = 'webservices.amazon.it';
const REGION = 'eu-west-1';
const SERVICE = 'ProductAdvertisingAPI';
const TARGET = 'com.amazon.paapi5.v1.ProductAdvertisingAPIv1.GetItems';

function corsHeaders(req) {
  const origin = req.headers.get('origin') || '';
  return {
    'Access-Control-Allow-Origin': origin === ALLOWED_ORIGIN ? origin : ALLOWED_ORIGIN,
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'apikey, authorization, content-type',
    'Vary': 'Origin',
  };
}
function json(req, body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders(req), 'Content-Type': 'application/json; charset=utf-8' },
  });
}
const SHORT_HOSTS = new Set(['amzn.eu', 'amzn.to', 'a.co', 'amzn.asia']);
function asinFromUrl(url) {
  const m = String(url || '').match(/\/(?:dp|gp\/product|gp\/aw\/d|product)\/([A-Z0-9]{10})(?:[/?#]|$)/i);
  return m ? m[1].toUpperCase() : null;
}
function extractAsin(body) {
  if (body?.asin && /^[A-Z0-9]{10}$/i.test(String(body.asin).trim())) return String(body.asin).trim().toUpperCase();
  return asinFromUrl(body?.url);
}
// Link corti (amzn.eu/amzn.to/a.co): l'ASIN non è nel link, va risolto
// server-side seguendo il redirect fino alla pagina /dp/ASIN.
async function resolveShortUrlAsin(rawUrl) {
  let url;
  try { url = new URL(String(rawUrl || '').trim()); } catch { return null; }
  if (url.protocol !== 'https:' || !SHORT_HOSTS.has(url.hostname.toLowerCase())) return null;
  let current = url.toString();
  for (let hop = 0; hop < 5; hop++) {
    const asin = asinFromUrl(current);
    if (asin) return asin;
    let res;
    try {
      res = await fetch(current, {
        method: 'GET',
        redirect: 'manual',
        headers: { 'User-Agent': 'Mozilla/5.0 (compatible; ConvertiIDAmazon/1.0)' },
      });
    } catch { return null; }
    // Con redirect follow alcuni runtime espongono già l'URL finale.
    const finalAsin = asinFromUrl(res.url);
    if (finalAsin) return finalAsin;
    const location = res.headers.get('location');
    if (!location || res.status < 300 || res.status >= 400) return asinFromUrl(location);
    current = new URL(location, current).toString();
    // Segui solo verso domini Amazon o altri short host noti.
    const host = new URL(current).hostname.toLowerCase();
    if (!SHORT_HOSTS.has(host) && !/(^|\.)amazon\.[a-z.]+$/.test(host)) return asinFromUrl(current);
  }
  return asinFromUrl(current);
}
async function resolveAsin(body) {
  return extractAsin(body) || await resolveShortUrlAsin(body?.url);
}
const enc = new TextEncoder();
async function sha256Hex(text) {
  const buf = await crypto.subtle.digest('SHA-256', enc.encode(text));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
}
async function hmac(keyBytes, text) {
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(text)));
}
async function sign(payload, accessKey, secretKey, now = new Date()) {
  const amzDate = now.toISOString().replace(/[:-]|\.\d{3}/g, '');
  const dateStamp = amzDate.slice(0, 8);
  const canonicalHeaders =
    `content-encoding:amz-1.0\ncontent-type:application/json; charset=utf-8\nhost:${HOST}\nx-amz-date:${amzDate}\nx-amz-target:${TARGET}\n`;
  const signedHeaders = 'content-encoding;content-type;host;x-amz-date;x-amz-target';
  const canonicalRequest = ['POST', '/paapi5/getitems', '', canonicalHeaders, signedHeaders, await sha256Hex(payload)].join('\n');
  const scope = `${dateStamp}/${REGION}/${SERVICE}/aws4_request`;
  const stringToSign = ['AWS4-HMAC-SHA256', amzDate, scope, await sha256Hex(canonicalRequest)].join('\n');
  let k = await hmac(enc.encode('AWS4' + secretKey), dateStamp);
  k = await hmac(k, REGION);
  k = await hmac(k, SERVICE);
  k = await hmac(k, 'aws4_request');
  const sigBytes = await hmac(k, stringToSign);
  const signature = [...sigBytes].map(b => b.toString(16).padStart(2, '0')).join('');
  return {
    amzDate,
    authorization: `AWS4-HMAC-SHA256 Credential=${accessKey}/${scope}, SignedHeaders=${signedHeaders}, Signature=${signature}`,
  };
}

// Diagnostica sicura: solo status HTTP, codici/messaggi errore Amazon e
// conteggio items. Mai chiavi, firma o payload firmato.
function amazonDiagnostics(res, data) {
  const errors = [];
  if (Array.isArray(data?.Errors)) {
    for (const e of data.Errors) {
      errors.push({ Code: e?.Code ?? null, Message: e?.Message ?? e?.message ?? null });
    }
  }
  // Errori PA-API 4xx: formato { __type: '...#NomeEccezione', message: '...' }
  if (!errors.length && (data?.__type || data?.message || data?.Message || data?.Code)) {
    errors.push({
      Code: data.Code ?? (data.__type ? String(data.__type).split('#').pop() : null),
      Message: data.Message ?? data.message ?? null,
    });
  }
  const items = data?.ItemsResult?.Items;
  return {
    amazonStatus: res ? res.status : null,
    amazonErrors: errors,
    itemsCount: Array.isArray(items) ? items.length : 0,
  };
}

async function callAmazon(payloadObj, accessKey, secretKey) {
  const payload = JSON.stringify(payloadObj);
  const { amzDate, authorization } = await sign(payload, accessKey, secretKey);
  const res = await fetch(`https://${HOST}/paapi5/getitems`, {
    method: 'POST',
    headers: {
      'Content-Encoding': 'amz-1.0',
      'Content-Type': 'application/json; charset=utf-8',
      'Host': HOST,
      'X-Amz-Date': amzDate,
      'X-Amz-Target': TARGET,
      'Authorization': authorization,
    },
    body: payload,
  });
  const data = await res.json().catch(() => null);
  return { res, data, diagnostics: amazonDiagnostics(res, data) };
}

Deno.serve(async (req) => {
  if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: corsHeaders(req) });
  if (req.method !== 'POST') return json(req, { errore: 'Metodo non consentito' }, 405);
  let body;
  try { body = await req.json(); } catch { return json(req, { errore: 'JSON non valido' }, 400); }
  const asin = await resolveAsin(body);
  if (!asin) return json(req, {
    errore: 'ASIN non trovato nel link',
    amazonStatus: null, amazonErrors: [], itemsCount: 0,
  }, 400);
  const accessKey = Deno.env.get('AMAZON_ACCESS_KEY');
  const secretKey = Deno.env.get('AMAZON_SECRET_KEY');
  if (!accessKey || !secretKey) return json(req, { errore: 'Chiavi Amazon non configurate sul server' }, 500);

  const basePayload = {
    ItemIds: [asin],
    ItemIdType: 'ASIN',
    PartnerTag: 'eiapromo-21',
    PartnerType: 'Associates',
    Marketplace: 'www.amazon.it',
  };
  let attempt;
  try {
    attempt = await callAmazon({
      ...basePayload,
      Resources: [
        'ItemInfo.Title',
        'Offers.Listings.Price',
        'Offers.Listings.SavingBasis',
        'Offers.Listings.Price.Savings.Percentage',
      ],
    }, accessKey, secretKey);
    // Se Amazon rifiuta una Resource, riprova una volta con quelle minime:
    // prezzo nuovo da Offers.Listings.Price (SavingBasis assente = solo nuovo).
    const resourceError = attempt.diagnostics.amazonErrors.some(e =>
      /resource|invalidparameter/i.test(`${e.Code || ''} ${e.Message || ''}`));
    if (resourceError) {
      console.log('prezzi-amazon retry resources minime', JSON.stringify({ asin, ...attempt.diagnostics }));
      const retry = await callAmazon({
        ...basePayload,
        Resources: ['ItemInfo.Title', 'Offers.Listings.Price'],
      }, accessKey, secretKey);
      retry.diagnostics = { ...retry.diagnostics, firstAttempt: attempt.diagnostics };
      attempt = retry;
    }
  } catch {
    const diagnostics = { amazonStatus: null, amazonErrors: [], itemsCount: 0 };
    console.log('prezzi-amazon errore rete', JSON.stringify({ asin, ...diagnostics }));
    return json(req, { errore: 'Amazon non raggiungibile, riprova', ...diagnostics }, 502);
  }
  const { res, data, diagnostics } = attempt;
  const item = data?.ItemsResult?.Items?.[0];
  if (!res.ok || !item) {
    console.log('prezzi-amazon nessun item', JSON.stringify({ asin, ...diagnostics }));
    const e = diagnostics.amazonErrors[0];
    return json(req, {
      errore: e ? `Amazon: ${e.Code || 'errore'} - ${e.Message || ''}`.trim() : 'Prodotto non trovato su Amazon',
      ...diagnostics,
    }, res.ok ? 404 : 502);
  }
  const listing = item.Offers?.Listings?.[0] || {};
  const prezzoNuovo = listing.Price?.Amount ?? null;
  const prezzoVecchio = listing.SavingBasis?.Amount ?? null;
  let sconto = listing.Price?.Savings?.Percentage ?? null;
  if (sconto == null && prezzoVecchio && prezzoNuovo && prezzoVecchio > prezzoNuovo) {
    sconto = Math.round((1 - prezzoNuovo / prezzoVecchio) * 100);
  }
  if (prezzoNuovo == null) {
    console.log('prezzi-amazon item senza prezzo', JSON.stringify({ asin, ...diagnostics }));
    return json(req, { errore: 'Prezzo non disponibile su Amazon', ...diagnostics }, 404);
  }
  return json(req, {
    asin,
    titolo: item.ItemInfo?.Title?.DisplayValue ?? null,
    prezzoNuovo,
    prezzoVecchio,
    scontoPercentuale: sconto,
    valuta: listing.Price?.Currency ?? listing.SavingBasis?.Currency ?? 'EUR',
  });
});
