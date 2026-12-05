#!/usr/bin/env node
/*
 * js_crawl.js — a JS-rendering crawler for pentagent.
 *
 * Renders pages in headless Chromium (Playwright) so single-page apps and
 * JS-built navigation are discovered — the gap katana/ffuf leave. Same-origin
 * BFS up to a depth / page cap. For each page it collects anchor links, form
 * actions (method + input names), and the URLs the page actually fetches
 * (XHR/fetch), then prints one JSON object per discovered endpoint to stdout.
 *
 * Output (JSONL): {"url","method","params":[...],"source":"link|form|xhr"}
 *
 * Usage: node js_crawl.js <url> [--depth N] [--max-pages N] [--timeout MS]
 *                                [--header "Name: Value"]...
 * It never submits forms or sends state-changing requests itself; it only
 * observes what the page loads. Read-only.
 */
'use strict';

function parseArgs(argv) {
  const a = { url: null, depth: 2, maxPages: 40, timeout: 15000, headers: {} };
  const rest = argv.slice(2);
  for (let i = 0; i < rest.length; i++) {
    const t = rest[i];
    if (t === '--depth') a.depth = parseInt(rest[++i], 10);
    else if (t === '--max-pages') a.maxPages = parseInt(rest[++i], 10);
    else if (t === '--timeout') a.timeout = parseInt(rest[++i], 10);
    else if (t === '--header') {
      const h = rest[++i] || '';
      const idx = h.indexOf(':');
      if (idx > 0) a.headers[h.slice(0, idx).trim()] = h.slice(idx + 1).trim();
    } else if (!a.url && t && !t.startsWith('--')) a.url = t;
  }
  return a;
}

function sameOrigin(u, origin) {
  try { return new URL(u).origin === origin; } catch { return false; }
}
function stripFrag(u) {
  try { const x = new URL(u); x.hash = ''; return x.toString(); } catch { return u; }
}
function paramsOf(u) {
  try { return [...new URL(u).searchParams.keys()]; } catch { return []; }
}

async function main() {
  const args = parseArgs(process.argv);
  if (!args.url) { process.stderr.write('usage: js_crawl.js <url>\n'); process.exit(2); }

  let playwright;
  try { playwright = require('playwright'); }
  catch (e) { process.stderr.write('playwright not available: ' + e.message + '\n'); process.exit(3); }

  const origin = new URL(args.url).origin;
  const browser = await playwright.chromium.launch({ args: ['--no-sandbox'] });
  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    extraHTTPHeaders: args.headers,
  });

  const emitted = new Set();
  function emit(obj) {
    const key = obj.source + ' ' + obj.method + ' ' + obj.url;
    if (emitted.has(key)) return;
    emitted.add(key);
    process.stdout.write(JSON.stringify(obj) + '\n');
  }

  const seen = new Set();
  const queue = [[stripFrag(args.url), 0]];
  seen.add(stripFrag(args.url));
  let visited = 0;

  while (queue.length && visited < args.maxPages) {
    const [url, depth] = queue.shift();
    visited++;
    const page = await context.newPage();

    // Observe requests the page makes (XHR/fetch/documents).
    page.on('request', (req) => {
      const ru = req.url();
      if (!sameOrigin(ru, origin)) return;
      const rt = req.resourceType();
      if (rt === 'xhr' || rt === 'fetch') {
        emit({ url: ru, method: req.method(), params: paramsOf(ru), source: 'xhr' });
      }
    });

    try {
      await page.goto(url, { waitUntil: 'networkidle', timeout: args.timeout });
    } catch (e) {
      try { await page.goto(url, { waitUntil: 'domcontentloaded', timeout: args.timeout }); }
      catch (e2) { await page.close(); continue; }
    }

    // The page itself is an endpoint.
    emit({ url, method: 'GET', params: paramsOf(url), source: 'link' });

    // Anchor links.
    let links = [];
    try { links = await page.$$eval('a[href]', (els) => els.map((e) => e.href)); } catch {}
    for (const l of links) {
      const cu = stripFrag(l);
      if (!sameOrigin(cu, origin)) continue;
      emit({ url: cu, method: 'GET', params: paramsOf(cu), source: 'link' });
      if (depth + 1 <= args.depth && !seen.has(cu) && seen.size < args.maxPages * 4) {
        seen.add(cu);
        queue.push([cu, depth + 1]);
      }
    }

    // Forms: action, method, input/select/textarea names.
    let forms = [];
    try {
      forms = await page.$$eval('form', (els) => els.map((f) => ({
        action: f.action || location.href,
        method: (f.method || 'GET').toUpperCase(),
        params: Array.from(f.querySelectorAll('input,select,textarea'))
          .map((i) => i.name).filter(Boolean),
      })));
    } catch {}
    for (const f of forms) {
      if (!sameOrigin(f.action, origin)) continue;
      emit({ url: stripFrag(f.action), method: f.method, params: f.params, source: 'form' });
    }

    await page.close();
  }

  await browser.close();
}

main().catch((e) => { process.stderr.write('js_crawl error: ' + (e && e.message) + '\n'); process.exit(1); });
