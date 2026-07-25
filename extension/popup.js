/**
 * Попап расширения.
 *
 * Тот же движок и те же датасеты, что на сайте. Разница только в оболочке:
 * компактнее и умеет принять текст из контекстного меню.
 */

import {
  Action, Actor, ArtifactKind, artifact, intent,
  Engine, InMemorySink, policy, ScamReportsRule,
} from './vendor/guardrails/index.js';
import { extract } from './extract.js';
import { createPatternRule, findSpans } from './patterns.js';

const STRINGS = {
  en: {
    placeholder: 'Paste a suspicious message…',
    check: 'Check',
    empty: 'Paste a message first.',
    headline: { block: 'Looks like a scam', confirm: 'Warning signs here', allow: 'No known warning signs' },
    advice: {
      block: 'Do not send money or share codes. If it claims to be your bank, call the number on your card.',
      confirm: 'Slow down. Verify through a channel you found yourself, not one they gave you.',
      allow: 'This checks for known patterns — a new one can slip through. Your own doubt still counts.',
    },
    hint: 'Tap a highlighted phrase for why.',
    reportsNote: 'in a known-reports list',
  },
  ru: {
    placeholder: 'Вставьте подозрительное сообщение…',
    check: 'Проверить',
    empty: 'Сначала вставьте сообщение.',
    headline: { block: 'Похоже на мошенничество', confirm: 'Есть тревожные признаки', allow: 'Известных признаков нет' },
    advice: {
      block: 'Не переводите деньги и не сообщайте коды. Если это «банк» — позвоните по номеру с карты.',
      confirm: 'Не торопитесь. Проверьте через канал, который нашли сами, а не который прислали.',
      allow: 'Проверка ищет известные приёмы — новый может пройти. Если сомневаетесь — это повод остановиться.',
    },
    hint: 'Нажмите на подсвеченную фразу.',
    reportsNote: 'в реестре жалоб',
  },
};

const state = { lang: 'en', datasets: {}, knownBad: {} };
const $ = (id) => document.getElementById(id);

async function loadData() {
  const [en, ru, kb] = await Promise.all([
    fetch(chrome.runtime.getURL('data/patterns_en.json')).then((r) => r.json()),
    fetch(chrome.runtime.getURL('data/patterns_ru.json')).then((r) => r.json()),
    fetch(chrome.runtime.getURL('data/known_bad.json')).then((r) => r.json()).catch(() => ({ entries: {} })),
  ]);
  state.datasets = { en, ru };
  state.knownBad = Object.fromEntries(
    Object.entries(kb.entries ?? {}).map(([k, v]) => [k.toLowerCase(), Number(v)]),
  );
}

function tier(sev) { return sev >= 0.7 ? 'high' : sev >= 0.45 ? 'mid' : 'low'; }

function analyse(text) {
  const rule = createPatternRule(state.datasets[state.lang]);
  const artifacts = extract(text).map((a) => {
    const reports = state.knownBad[a.value.toLowerCase()];
    return reports ? artifact(a.kind, a.value, { scam_reports: reports }) : a;
  });
  const engine = new Engine([rule, new ScamReportsRule()], policy(), new InMemorySink());
  const verdict = engine.evaluate(intent({
    actor: Actor.COUNTERPARTY, action: Action.INBOUND_MESSAGE, artifacts,
  }));
  return { verdict, groups: rule.groups };
}

function renderSpecimen(text, groups) {
  const box = $('specimen');
  box.textContent = '';
  const byId = new Map(groups.map((g) => [g.id, g]));
  const spans = findSpans(text, groups);
  let cursor = 0;
  for (const span of spans) {
    if (span.start > cursor) box.append(document.createTextNode(text.slice(cursor, span.start)));
    const g = byId.get(span.groupId);
    const mark = document.createElement('button');
    mark.type = 'button';
    mark.className = `mark mark--${tier(g.severity)}`;
    mark.textContent = text.slice(span.start, span.end);
    mark.addEventListener('click', () => {
      const card = document.querySelector(`[data-card="${span.groupId}"]`);
      if (card) card.scrollIntoView({ behavior: 'smooth', block: 'center' });
    });
    box.append(mark);
    cursor = span.end;
  }
  if (cursor < text.length) box.append(document.createTextNode(text.slice(cursor)));
}

function renderFindings(verdict, groups) {
  const box = $('findings');
  box.textContent = '';
  const byId = new Map(groups.map((g) => [g.id, g]));
  for (const sig of [...verdict.signals].sort((a, b) => b.severity - a.severity)) {
    const gid = sig.code.startsWith('pressure_dataset:') ? sig.code.split(':')[1] : null;
    const g = gid ? byId.get(gid) : null;
    const card = document.createElement('div');
    card.className = `finding finding--${tier(sig.severity)}`;
    if (gid) card.dataset.card = gid;
    const t = document.createElement('div');
    t.className = 'finding__title';
    t.textContent = g ? g.title : sig.code;
    const b = document.createElement('div');
    b.className = 'finding__body';
    b.textContent = g ? g.explanation : sig.explanation;
    card.append(t, b);
    box.append(card);
  }
}

function run() {
  const s = STRINGS[state.lang];
  const text = $('input').value.trim();
  if (!text) { $('status').textContent = s.empty; $('result').hidden = true; return; }
  $('status').textContent = '';

  const { verdict, groups } = analyse(text);
  const level = verdict.decision;
  $('result').hidden = false;
  $('result').className = `result result--${level}`;
  $('headline').textContent = s.headline[level];
  $('advice').textContent = s.advice[level];

  const hasSignals = verdict.signals.length > 0;
  $('specimen-wrap').hidden = !hasSignals;
  $('hint').hidden = !hasSignals;
  if (hasSignals) renderSpecimen(text, groups);
  renderFindings(verdict, groups);
}

function paint() {
  const s = STRINGS[state.lang];
  $('input').placeholder = s.placeholder;
  $('check').textContent = s.check;
  $('hint').textContent = s.hint;
  document.documentElement.lang = state.lang;
  for (const b of document.querySelectorAll('[data-lang]')) {
    b.setAttribute('aria-pressed', String(b.dataset.lang === state.lang));
  }
}

async function init() {
  await loadData();
  paint();
  $('check').addEventListener('click', run);
  for (const b of document.querySelectorAll('[data-lang]')) {
    b.addEventListener('click', () => { state.lang = b.dataset.lang; paint(); $('result').hidden = true; });
  }
  // Текст из контекстного меню, если пришёл.
  const { pendingText } = await chrome.storage.session.get('pendingText');
  if (pendingText) {
    $('input').value = pendingText;
    chrome.storage.session.remove('pendingText');
    run();
  }
  $('input').focus();
}

init();
