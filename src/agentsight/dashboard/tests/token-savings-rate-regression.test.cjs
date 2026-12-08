const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const test = require('node:test');
const babel = require('@babel/core');

// Regression: each session row printed the server's per-session
// `compounded_savings_rate` (compounded_saved / total_tokens) while the
// summary card and the column tooltip use compounded_saved / baseline_tokens,
// so the same metric disagreed across the page and the row could exceed 100 %.
// The ATIF savings card had the same defect against its own "Original /
// Actual" numbers, which it renders from the baseline fields.

function loadPageModule(relativePath, requireImpl = () => ({})) {
  const out = babel.transformFileSync(join(process.cwd(), relativePath), {
    presets: [
      ['@babel/preset-env', { targets: { node: 'current' } }],
      ['@babel/preset-typescript', { isTSX: true, allExtensions: true }],
      ['@babel/preset-react', { runtime: 'classic' }],
    ],
  });
  const module = { exports: {} };
  const fn = new Function('require', 'module', 'exports', out.code);
  fn(requireImpl, module, module.exports);
  return module.exports;
}

function* walk(node) {
  if (node == null || typeof node !== 'object') return;
  if (Array.isArray(node)) {
    for (const child of node) yield* walk(child);
    return;
  }
  if (typeof node.type === 'string' || typeof node.type === 'function') {
    yield node;
  }
  if (node.children) {
    yield* walk(node.children);
  }
}

const findAll = (node, predicate) => [...walk(node)].filter(predicate);

function textOf(node) {
  if (node == null || typeof node === 'boolean') return '';
  if (typeof node === 'string' || typeof node === 'number') return String(node);
  if (Array.isArray(node)) return node.map(textOf).join('');
  if (typeof node === 'object' && node.children) return textOf(node.children);
  return '';
}

const makeSummary = (overrides = {}) => ({
  total_input_tokens: 70,
  total_output_tokens: 30,
  total_tokens: 100,
  baseline_tokens: 100,
  total_saved_tokens: 0,
  total_compounded_saved: 0,
  savings_rate: 0,
  compounded_savings_rate: 0,
  total_tool_saved: 0,
  total_mcp_saved: 0,
  total_compounded_tool_saved: 0,
  total_compounded_mcp_saved: 0,
  strategy_breakdown: [],
  ...overrides,
});

const makeSession = (id, overrides = {}) => ({
  session_id: id,
  agent_name: 'Agent',
  request_count: 1,
  total_input_tokens: 70,
  total_output_tokens: 30,
  total_tokens: 100,
  baseline_tokens: 100,
  saved_tokens: 0,
  compounded_saved: 0,
  savings_rate: 0,
  compounded_savings_rate: 0,
  tool_saved: 0,
  mcp_saved: 0,
  optimization_items: [],
  ...overrides,
});

async function renderTokenSavings({ summary, sessions, savingsOverride }) {
  const savingsModule = savingsOverride ?? loadPageModule('src/utils/savings.ts');
  const savingsSortModule = loadPageModule('src/utils/savingsSort.ts', (name) => {
    if (name === './savings') return savingsModule;
    throw new Error(`unexpected require from savingsSort: ${name}`);
  });

  const pageStates = [];
  const pageRefs = [];
  let currentStates = pageStates;
  let currentRefs = pageRefs;
  let stateIndex = 0;
  let refIndex = 0;

  const hooks = {
    useState(initial) {
      const states = currentStates;
      const idx = stateIndex++;
      if (!(idx in states)) {
        states[idx] = typeof initial === 'function' ? initial() : initial;
      }
      return [
        states[idx],
        (value) => {
          states[idx] = typeof value === 'function' ? value(states[idx]) : value;
        },
      ];
    },
    useRef(initial) {
      const refs = currentRefs;
      const idx = refIndex++;
      if (!(idx in refs)) {
        refs[idx] = { current: initial };
      }
      return refs[idx];
    },
    useMemo: (factory) => factory(),
    useCallback: (fn) => fn,
    useEffect() {},
  };

  const Fragment = Symbol.for('react.fragment');
  const createElement = (type, props, ...children) => ({
    type,
    props: props ?? {},
    children,
  });
  const reactStub = {
    __esModule: true,
    default: { createElement, Fragment, ...hooks },
    createElement,
    Fragment,
    ...hooks,
  };

  const componentStub = (name) => ({ [name]: () => null });
  const payload = {
    stats_available: true,
    summary,
    sessions,
    optimization_tips: [],
  };

  const pageModule = loadPageModule('src/pages/TokenSavingsPage.tsx', (name) => {
    if (name === 'react') return reactStub;
    if (name === 'react-router-dom') {
      return { useSearchParams: () => [new URLSearchParams(), () => undefined] };
    }
    if (name === 'recharts') {
      return {
        ...componentStub('PieChart'),
        ...componentStub('Pie'),
        ...componentStub('Cell'),
        ...componentStub('ResponsiveContainer'),
      };
    }
    if (name === '../utils/apiClient') {
      return {
        fetchAgentNames: async () => [],
        fetchTokenSavings: async () => payload,
      };
    }
    if (name === '../utils/optimizationStrategies') {
      return { OPTIMIZATION_STRATEGIES: {} };
    }
    if (name === '../utils/savingsCsv') {
      return { downloadSavingsCsv: () => undefined };
    }
    if (name === '../utils/savingsSort') return savingsSortModule;
    if (name === '../utils/savings') return savingsModule;
    if (name === '../components/DateTimePicker') return componentStub('DateTimePicker');
    if (name === '../components/CopyButton') return componentStub('CopyButton');
    if (name === '../components/SessionIdHelp') return componentStub('SessionIdHelp');
    if (name === '../i18n') {
      return {
        useI18n: () => ({
          t: (key, params) => (params && 'n' in params ? `${key}:${params.n}` : key),
        }),
        useLocaleTag: () => 'en-US',
      };
    }
    throw new Error(`unexpected require from TokenSavingsPage: ${name}`);
  });

  const renderPage = () => {
    currentStates = pageStates;
    currentRefs = pageRefs;
    stateIndex = 0;
    refIndex = 0;
    return pageModule.TokenSavingsPage();
  };

  const renderChild = (element) => {
    currentStates = [];
    currentRefs = [];
    stateIndex = 0;
    refIndex = 0;
    return element.type(element.props);
  };

  const initialTree = renderPage();
  const queryButton = findAll(
    initialTree,
    (el) => el.type === 'button' && textOf(el) === 'common.query',
  )[0];
  assert.ok(queryButton, 'TokenSavingsPage must render its query button');
  await queryButton.props.onClick();

  const tree = renderPage();
  return { tree, renderChild };
}

test('session rows render the baseline formula shared with the summary card', () => {
  const page = loadPageModule('src/utils/savings.ts');
  assert.equal(typeof page.compoundedSavingsRate, 'function',
    'the shared rate helper must be exported');

  // Server-shaped SessionSavings row: saved=30, total=100, baseline=130.
  const rate = page.compoundedSavingsRate(30, 130);
  assert.equal(rate.toFixed(1), '23.1', 'rate must be compounded_saved / baseline_tokens');
  assert.notEqual(rate.toFixed(1), '30.0', 'the server per-total rate must not be shown');
  assert.equal(page.compoundedSavingsRate(30, 0), 0, 'a zero baseline must not divide by zero');

  // The numeric helper is only half the fix: pin that the row and the summary
  // card both go through it, so the two surfaces cannot drift apart again.
  const source = readFileSync(join(process.cwd(), 'src/pages/TokenSavingsPage.tsx'), 'utf8');
  const row = source.slice(source.indexOf('const SessionRow'), source.indexOf('// ─── Main page'));
  assert.match(
    row,
    /compoundedSavingsRate\(session\.compounded_saved, session\.baseline_tokens\)/,
    'the session row must compute its rate from the baseline',
  );
  assert.doesNotMatch(row, /session\.compounded_savings_rate/,
    'the server rate divides by actual total tokens and must not drive the row');
  assert.match(
    source,
    /const savingsRate = compoundedSavingsRate\(totalCompoundedSaved, baselineTokens\);/,
    'the summary card must share the same formula',
  );
});

test('the ATIF savings card uses the baseline formula, not the server savings_rate', () => {
  const page = loadPageModule('src/utils/savings.ts');
  // The card shows original 130, actual 100, saved 30; its percentage must be
  // 30 / 130 = 23.1 %, not the server's 30 / 100 = 30 %.
  const rate = page.compoundedSavingsRate(30, 130);
  assert.equal(rate.toFixed(1), '23.1', 'ATIF card rate must be saved / original');
  assert.notEqual(rate.toFixed(1), '30.0', 'actual-token denominator must not be used');

  const source = readFileSync(join(process.cwd(), 'src/pages/AtifViewerPage.tsx'), 'utf8');
  assert.match(
    source,
    /compoundedSavingsRate\(\s*savingsDetail\.total_compounded_saved,\s*savingsDetail\.total_original_tokens,?\s*\)/,
    'the ATIF card must share the savings page baseline formula',
  );
  assert.doesNotMatch(
    source,
    /savingsDetail\.savings_rate/,
    'the server rate divides by actual tokens and must not drive the card',
  );
});

test('compoundedSavingsRate rejects non-finite or negative inputs and bounds ratios to [0, 100]', () => {
  const { compoundedSavingsRate } = loadPageModule('src/utils/savings.ts');

  for (const [saved, baseline, label] of [
    [NaN, 100, 'NaN saved'],
    [Infinity, 100, '+Infinity saved'],
    [-Infinity, 100, '-Infinity saved'],
    [-25, 100, 'negative saved'],
    [0, 100, 'zero saved'],
    [-0, 100, 'negative zero saved'],
    [50, Infinity, '+Infinity baseline'],
    [Infinity, Infinity, 'Infinity / Infinity'],
    [50, -Infinity, '-Infinity baseline'],
    [50, NaN, 'NaN baseline'],
    [50, 0, 'zero baseline'],
    [50, -10, 'negative baseline'],
  ]) {
    const rate = compoundedSavingsRate(saved, baseline);
    assert.equal(Object.is(rate, 0), true, `${label} must return +0, got ${rate}`);
  }

  assert.equal(compoundedSavingsRate(100, 100), 100, '100% savings stays at 100');
  assert.equal(compoundedSavingsRate(150, 100), 100, 'saved > baseline must clamp to 100');
  assert.equal(compoundedSavingsRate(1e308, 1e-10), 100, 'overflowing ratio must clamp to 100');
  assert.equal(compoundedSavingsRate(30, 130).toFixed(1), '23.1', 'normal ratios remain exact');
});

test('TokenSavingsPage bounds SVG ring, row progress bar, and baseline bar on non-finite and out-of-range inputs', async () => {
  for (const [saved, baseline, label] of [
    [-25, 100, 'negative saved'],
    [NaN, 100, 'NaN saved'],
    [Infinity, 100, '+Infinity saved'],
    [-Infinity, 100, '-Infinity saved'],
    [Infinity, Infinity, 'Infinity / Infinity'],
    [30, Infinity, '+Infinity baseline'],
  ]) {
    const { tree, renderChild } = await renderTokenSavings({
      summary: makeSummary({ total_compounded_saved: saved, baseline_tokens: baseline }),
      sessions: [makeSession('sess-bad', { compounded_saved: saved, baseline_tokens: baseline })],
    });

    const ring = findAll(tree, (el) => el.type === 'circle' && typeof el.props.strokeDasharray === 'string')[0];
    const ringLabel = findAll(tree, (el) => el.type === 'span' && el.props.className === 'text-lg font-bold text-gray-900')[0];
    assert.equal(ring.props.strokeDasharray, '0 213.6', `${label}: SVG ring strokeDasharray must stay non-negative and finite`);
    assert.equal(textOf(ringLabel), '0.0%', `${label}: summary ring label must format as 0.0%`);

    const baselineBar = findAll(tree, (el) => el.type === 'div' && el.props.className === 'bg-blue-500 transition-all');
    assert.equal(baselineBar.length, 0, `${label}: baseline comparison bar must be omitted for non-finite or non-positive totals`);

    const rowEl = findAll(tree, (el) => typeof el.type === 'function' && el.type.name === 'SessionRow')[0];
    const rowTree = renderChild(rowEl);
    const bar = findAll(rowTree, (el) => el.type === 'div' && el.props.className === 'h-full bg-green-500 rounded-full')[0];
    const rowLabel = findAll(rowTree, (el) => el.type === 'span' && el.props.className === 'text-xs font-semibold text-green-600')[0];
    assert.equal(bar.props.style.width, '0%', `${label}: row progress bar width must clamp to 0%`);
    assert.equal(textOf(rowLabel), '0.0%', `${label}: row label must format as 0.0%`);
  }

  // Over-100% saved vs baseline + negative total tokens + top-5 breakdown anomalies.
  const overRendered = await renderTokenSavings({
    summary: makeSummary({ total_tokens: -50, total_compounded_saved: 150, baseline_tokens: 100 }),
    sessions: [
      makeSession('sess-over', {
        compounded_saved: 150,
        baseline_tokens: 100,
        optimization_items: [
          { id: 'item-nan', category: 'tool_output', compounded_saved: NaN },
          { id: 'item-neg', category: 'tool_output', compounded_saved: -10 },
          { id: 'item-mid', category: 'tool_output', compounded_saved: 50 },
          { id: 'item-ok', category: 'tool_output', compounded_saved: 100 },
        ],
      }),
    ],
  });
  const overRing = findAll(overRendered.tree, (el) => el.type === 'circle' && typeof el.props.strokeDasharray === 'string')[0];
  const overRingLabel = findAll(overRendered.tree, (el) => el.type === 'span' && el.props.className === 'text-lg font-bold text-gray-900')[0];
  assert.equal(overRing.props.strokeDasharray, '213.6 213.6', 'over-100% savings must cap SVG ring dasharray');
  assert.equal(textOf(overRingLabel), '100.0%', 'over-100% savings must cap displayed summary rate at 100.0%');

  const usedBar = findAll(overRendered.tree, (el) => el.type === 'div' && el.props.className === 'bg-blue-500 transition-all')[0];
  const savedBar = findAll(overRendered.tree, (el) => el.type === 'div' && el.props.className === 'bg-emerald-400 transition-all')[0];
  assert.equal(usedBar.props.style.width, '0%', 'negative actual tokens must clamp baseline used bar to 0%');
  assert.equal(savedBar.props.style.width, '100%', 'over-100% saved tokens must clamp baseline saved bar to 100%');

  const breakdownEl = findAll(overRendered.tree, (el) => typeof el.type === 'function' && el.type.name === 'SavingsBreakdownPanel')[0];
  const breakdownTree = overRendered.renderChild(breakdownEl);
  const breakdownBars = findAll(
    breakdownTree,
    (el) => el.type === 'div' && el.props.className === 'h-full bg-gradient-to-r from-green-400 to-green-600 rounded-full transition-all',
  );
  const breakdownLabels = findAll(
    breakdownTree,
    (el) => el.type === 'span' && el.props.className === 'absolute inset-0 flex items-center px-2 text-xs font-medium text-gray-700',
  );
  assert.deepEqual(
    breakdownLabels.map(textOf),
    ['common.tokens:100', 'common.tokens:50', 'common.tokens:-10', 'common.tokens:NaN'],
    'SavingsBreakdownPanel must sort finite items descending ahead of NaN',
  );
  assert.deepEqual(
    breakdownBars.map((bar) => bar.props.style.width),
    ['100%', '50%', '0%', '0%'],
    'SavingsBreakdownPanel bars must keep finite sorted order and clamp negative/NaN widths to 0%',
  );

  // Defense-in-depth: even if the rate helper returns NaN, Infinity, negative, or >100,
  // TokenSavingsPage clamps both the SVG ring and row progress bar locally.
  for (const [rawRate, expectedDash, expectedStroke, expectedBadge, expectedWidth, expectedLabel] of [
    [-20, '0 213.6', '#f59e0b', 'ts.needsWork', '0%', '0.0%'],
    [NaN, '0 213.6', '#f59e0b', 'ts.needsWork', '0%', '0.0%'],
    [Infinity, '0 213.6', '#f59e0b', 'ts.needsWork', '0%', '0.0%'],
    [180, '213.6 213.6', '#10b981', 'ts.excellent', '100%', '100.0%'],
  ]) {
    const { tree, renderChild } = await renderTokenSavings({
      summary: makeSummary({ total_compounded_saved: 30, baseline_tokens: 100 }),
      sessions: [makeSession('sess-guard', { compounded_saved: 30, baseline_tokens: 100 })],
      savingsOverride: { compoundedSavingsRate: () => rawRate },
    });
    const ring = findAll(tree, (el) => el.type === 'circle' && typeof el.props.strokeDasharray === 'string')[0];
    const ringLabel = findAll(tree, (el) => el.type === 'span' && el.props.className === 'text-lg font-bold text-gray-900')[0];
    const tierBadge = findAll(
      tree,
      (el) => el.type === 'span' && typeof el.props.className === 'string' && el.props.className.startsWith('px-2 py-0.5 rounded text-xs font-medium '),
    )[0];
    assert.equal(ring.props.strokeDasharray, expectedDash, `rawRate=${rawRate}: ring dasharray must be clamped`);
    assert.equal(ring.props.stroke, expectedStroke, `rawRate=${rawRate}: ring stroke must follow bounded rate`);
    assert.equal(textOf(ringLabel), expectedLabel, `rawRate=${rawRate}: ring label must be clamped`);
    assert.equal(textOf(tierBadge), expectedBadge, `rawRate=${rawRate}: tier badge must follow bounded rate`);

    const rowEl = findAll(tree, (el) => typeof el.type === 'function' && el.type.name === 'SessionRow')[0];
    const rowTree = renderChild(rowEl);
    const bar = findAll(rowTree, (el) => el.type === 'div' && el.props.className === 'h-full bg-green-500 rounded-full')[0];
    const rowLabel = findAll(rowTree, (el) => el.type === 'span' && el.props.className === 'text-xs font-semibold text-green-600')[0];
    assert.equal(bar.props.style.width, expectedWidth, `rawRate=${rawRate}: row width must be clamped`);
    assert.equal(textOf(rowLabel), expectedLabel, `rawRate=${rawRate}: row label must be clamped`);
  }
});

test('sortSavingsSessions preserves strict weak order when metrics contain NaN or Infinity', () => {
  const savingsModule = loadPageModule('src/utils/savings.ts');
  const { sortSavingsSessions } = loadPageModule('src/utils/savingsSort.ts', (name) => {
    if (name === './savings') return savingsModule;
    throw new Error(`unexpected require from savingsSort: ${name}`);
  });

  const rows = [
    makeSession('low', { compounded_saved: 10 }),
    makeSession('nan-1', { compounded_saved: NaN }),
    makeSession('high', { compounded_saved: 50 }),
    makeSession('inf', { compounded_saved: Infinity }),
    makeSession('neg-inf', { compounded_saved: -Infinity }),
    makeSession('nan-2', { compounded_saved: NaN }),
  ];
  const ids = (list) => list.map((row) => row.session_id);

  assert.deepEqual(
    ids(sortSavingsSessions(rows, { key: 'compounded_saved', direction: 'descending' })),
    ['high', 'low', 'nan-1', 'inf', 'neg-inf', 'nan-2'],
    'descending sort must order finite metrics descending and keep non-finite ties last',
  );
  assert.deepEqual(
    ids(sortSavingsSessions(rows, { key: 'compounded_saved', direction: 'ascending' })),
    ['low', 'high', 'nan-1', 'inf', 'neg-inf', 'nan-2'],
    'ascending sort must order finite metrics ascending and keep non-finite ties last',
  );

  const rateRows = [
    makeSession('mid', { compounded_saved: 30, baseline_tokens: 100 }),
    makeSession('nan-saved', { compounded_saved: NaN, baseline_tokens: 100 }),
    makeSession('high', { compounded_saved: 80, baseline_tokens: 100 }),
    makeSession('inf-base', { compounded_saved: Infinity, baseline_tokens: Infinity }),
    makeSession('neg-saved', { compounded_saved: -20, baseline_tokens: 100 }),
  ];
  assert.deepEqual(
    ids(sortSavingsSessions(rateRows, { key: 'compounded_savings_rate', direction: 'descending' })),
    ['high', 'mid', 'nan-saved', 'inf-base', 'neg-saved'],
    'savings rate sort descending must treat invalid/negative rates as 0% while preserving tie order',
  );
  assert.deepEqual(
    ids(sortSavingsSessions(rateRows, { key: 'compounded_savings_rate', direction: 'ascending' })),
    ['nan-saved', 'inf-base', 'neg-saved', 'mid', 'high'],
    'savings rate sort ascending must treat invalid/negative rates as 0% while preserving tie order',
  );
});
