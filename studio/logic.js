// What the playbook builder does with a playbook, without the page. Plain functions over the playbook's JSON, so they can
// be tested with `node --test studio/logic.test.js`. A classic script, not a module, so index.html works when opened from disk.
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory;
  else root.SoarLogic = factory(root.SOAR_CATALOG);
})(globalThis, function (catalog) {
  'use strict';

  const actions = new Map(catalog.actions.map(a => [a.name, a]));
  const facts = new Map(catalog.facts.map(f => [f.name, f]));
  const OPERATORS = {
    is: 'is', isNot: "isn't", contains: 'contains', doesNotContain: "doesn't contain", atLeast: 'is at least', atMost: 'is at most',
  };
  const BY_KIND = {
    Text: ['is', 'isNot', 'contains', 'doesNotContain'],
    List: ['contains', 'doesNotContain'],
    Number: ['atLeast', 'atMost', 'is', 'isNot'],
    Level: ['is', 'atLeast', 'atMost', 'isNot'],
    YesNo: ['is'],
  };
  const KEY_ORDER = ['$schema', 'id', 'name', 'description', 'owner', 'trigger', 'lookups', 'steps', 'limits', 'tests'];
  const STEP_ORDER = ['do', 'to', 'when', 'ifUnknown', 'approval', 'because', 'with'];

  const blank = () => ({
    $schema: '../schemas/playbook.schema.json', id: '', name: '', description: '', owner: '',
    trigger: {}, steps: [],
  });

  const slug = name => name.toLowerCase().normalize('NFKD').replace(/\p{M}/gu, '').replace(/[^a-z0-9]+/g, '-').replace(/^[^a-z]+|-+$/g, '').slice(0, 50).replace(/-+$/, '');

  // Facts a lookup adds: its row count, and any column the playbook already mentions.
  function factInfo(name) {
    if (facts.has(name)) return facts.get(name);
    const m = /^lookup\.([a-z][A-Za-z0-9]*)\.([A-Za-z_]\w*)$/.exec(name || '');
    if (!m) return null;
    return m[2] === 'rows'
      ? { name, kind: 'Number', scope: 'Incident', levels: [], example: '1', description: `How many rows ${m[1]} found.` }
      // A column can be a number or text, so offer both kinds of comparison.
      : { name, kind: 'Column', scope: 'Incident', levels: [], example: '1', description: `${m[2]} from the first row of ${m[1]}.` };
  }

  const operatorsFor = name => {
    const kind = factInfo(name)?.kind;
    return kind === 'Column' ? ['atLeast', 'atMost', 'is', 'isNot', 'contains'] : BY_KIND[kind] || [];
  };

  const operatorOf = c => Object.keys(OPERATORS).find(o => o in c);

  /** A step's when as a flat list the form can show, or null when it has groups inside groups. */
  function readWhen(when) {
    if (when === undefined) return { mode: 'all', items: [] };
    const flat = list => list.every(c => c && typeof c === 'object' && 'fact' in c);
    if (Array.isArray(when)) return flat(when) ? { mode: 'all', items: when } : null;
    if ('fact' in when) return { mode: 'all', items: [when] };
    if (Array.isArray(when.anyOf) && Object.keys(when).length === 1) return flat(when.anyOf) ? { mode: 'any', items: when.anyOf } : null;
    if (Array.isArray(when.allOf) && Object.keys(when).length === 1) return flat(when.allOf) ? { mode: 'all', items: when.allOf } : null;
    return null;
  }

  function writeWhen({ mode, items }) {
    if (items.length === 0) return undefined;
    if (items.length === 1) return items[0];
    return mode === 'any' ? { anyOf: items } : items;
  }

  /** Text typed in a box, as the JSON value the fact expects. "a, b" becomes a list where a list is allowed. */
  function parseValue(factName, operator, text) {
    const kind = factInfo(factName)?.kind;
    const one = t => {
      if (kind === 'YesNo') return t === 'true';
      if ((kind === 'Number' || kind === 'Column') && t.trim() !== '' && Number.isFinite(Number(t))) return Number(t);
      return t.trim();
    };
    if (kind === 'YesNo' || operator === 'atLeast' || operator === 'atMost') return one(text);
    const parts = text.split(',').map(p => p.trim()).filter(Boolean);
    return parts.length > 1 ? parts.map(one) : one(text);
  }

  const showValue = v => (Array.isArray(v) ? v.join(', ') : String(v ?? ''));

  /** The playbook ready to save: tidy key order, and nothing empty left behind. Never drops something it doesn't know. */
  function clean(playbook) {
    const ordered = (o, order) => Object.fromEntries([...order.filter(k => k in o), ...Object.keys(o).filter(k => !order.includes(k))].map(k => [k, o[k]]));
    const isEmpty = v => v === undefined || v === '' || (Array.isArray(v) && v.length === 0) || (v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length === 0);
    const trim = o => Object.fromEntries(Object.entries(o).filter(([, v]) => !isEmpty(v)));
    const result = ordered(playbook, KEY_ORDER);
    result.trigger = trim(result.trigger || {});
    if (result.trigger.everyIncident === false) delete result.trigger.everyIncident;
    result.steps = (result.steps || []).map(s => {
      const step = trim(ordered(s, STEP_ORDER));
      if (step.with) step.with = trim(step.with);
      if (step.with && Object.keys(step.with).length === 0) delete step.with;
      const action = actions.get(step.do);
      if (action && step.to === action.targets[0].name) delete step.to;
      if (step.when === undefined) delete step.ifUnknown;
      return step;
    });
    if (Array.isArray(result.lookups)) result.lookups = result.lookups.map(l => (l && typeof l === 'object' ? trim(l) : l));
    if (result.limits && typeof result.limits === 'object') result.limits = trim(result.limits);
    for (const key of ['lookups', 'limits', 'tests']) if (isEmpty(result[key])) delete result[key];
    return result;
  }

  // Short lists stay on one line, as in the library, so the file is easy to read on GitHub.
  function toJson(playbook) {
    const write = (value, indent) => {
      if (value === null || typeof value !== 'object') return JSON.stringify(value);
      const entries = Array.isArray(value) ? null : Object.entries(value).filter(([, v]) => v !== undefined);
      const oneLine = Array.isArray(value)
        ? `[${value.map(v => write(v, 0)).join(', ')}]`
        : `{ ${entries.map(([k, v]) => `${JSON.stringify(k)}: ${write(v, 0)}`).join(', ')} }`;
      const nested = (entries ? entries.map(([, v]) => v) : value).some(v => v && typeof v === 'object' && Object.values(v).some(x => x && typeof x === 'object'));
      if (!nested && oneLine.length + indent <= 110 && !oneLine.includes('\n')) return oneLine === '{  }' ? '{}' : oneLine;
      const pad = ' '.repeat(indent + 2);
      const inner = Array.isArray(value)
        ? value.map(v => pad + write(v, indent + 2))
        : entries.map(([k, v]) => `${pad}${JSON.stringify(k)}: ${write(v, indent + 2)}`);
      const [open, close] = Array.isArray(value) ? '[]' : '{}';
      return `${open}\n${inner.join(',\n')}\n${' '.repeat(indent)}${close}`;
    };
    return write(clean(playbook), 0) + '\n';
  }

  // ----- In plain English -----

  const or = list => (list.length < 2 ? list.join('') : `${list.slice(0, -1).join(', ')} or ${list.at(-1)}`);
  const quote = s => `"${s}"`;

  function explainCondition(c) {
    if ('fact' in c) {
      const op = operatorOf(c);
      return `${c.fact} ${OPERATORS[op] || '?'} ${or([].concat(op ? c[op] : '?').map(String))}`;
    }
    if (c.not) return `not (${explainWhen(c.not)})`;
    const list = c.anyOf || c.allOf || [];
    return `(${list.map(explainCondition).join(c.anyOf ? ' or ' : ' and ')})`;
  }

  function explainWhen(when) {
    if (Array.isArray(when)) return when.map(explainCondition).join(' and ');
    return explainCondition(when).replace(/^\((.*)\)$/s, '$1');
  }

  function explainTrigger(t) {
    if (t.everyIncident) return ['every incident'];
    const lines = [];
    if (t.alertNameContains?.length) lines.push(`it has an alert with ${or(t.alertNameContains.map(quote))} in its name`);
    if (t.severity?.length) lines.push(`the severity is ${or(t.severity)}`);
    if (t.products?.length) lines.push(`an alert comes from ${or(t.products)}`);
    if (t.tactics?.length) lines.push(`an alert has the tactic ${or(t.tactics)}`);
    if (t.mustHave?.length) lines.push(`it has ${t.mustHave.map(e => (/^[aei]/.test(e) ? `an ${e}` : `a ${e}`)).join(' and ')} on it`);
    if (t.tagged?.length) lines.push(`it's tagged ${or(t.tagged.map(quote))}`);
    if (t.notTagged?.length) lines.push(`it isn't tagged ${or(t.notTagged.map(quote))}`);
    return lines;
  }

  const isAutomatic = step => {
    const action = actions.get(step.do);
    return !!action && action.canBeAutomatic && step.approval !== 'required';
  };

  function explainStep(step) {
    const action = actions.get(step.do);
    if (!action) return `Unknown action ${quote(step.do || '')}`;
    const target = action.targets.find(t => t.name === step.to) || action.targets[0];
    const detail = step.with?.message || step.with?.title || showValue(step.with?.tags) || step.with?.owner || step.with?.severity || step.with?.classification;
    const how = action.notifyOnly ? '' : isAutomatic(step) ? 'Automatically: ' : 'After approval: ';
    const when = step.when === undefined ? '' : `, if ${explainWhen(step.when)}`;
    const unknown = step.when === undefined ? '' : step.ifUnknown === 'ask' ? " If that can't be checked, ask." : " If that can't be checked, skip it.";
    return `${how}${action.verb} ${target.phrase}${detail ? ` (${detail})` : ''}${when}.${unknown}`;
  }

  // ----- Checks. CI has the final say; these catch the common mistakes while typing. -----

  function problems(playbook) {
    const p = clean(playbook);
    const found = [];
    const add = (where, message) => found.push({ where, message });
    if (!p.name) add('about', 'Give it a name.');
    if (p.name && !/^[a-z][a-z0-9]*(-[a-z0-9]+)*$/.test(p.id || '')) add('about', 'The id must be lower-case words joined with hyphens.');
    if (/^respond-/.test(p.id || '') || ['notify', 'rollback', 'catalog'].includes(p.id)) add('about', `The id ${quote(p.id)} is one the kit uses itself.`);
    if (!p.description) add('about', 'Say what it does, for the person who gets the alert.');
    if (!p.owner) add('about', 'Say who owns it.');

    const { notTagged, everyIncident, ...narrowing } = p.trigger;
    if (narrowing.titleContains) add('trigger', 'titleContains is now alertNameContains. Defender renames incidents, so a title can\'t be relied on.');
    if (!everyIncident && Object.keys(narrowing).length === 0) add('trigger', 'Say which incidents it runs for.');
    if (everyIncident && Object.keys(narrowing).length > 0) add('trigger', '"Every incident" is on, so the other choices would never matter. Turn one of them off.');
    for (const t of p.trigger.alertNameContains || []) if (t.trim().length < 3) add('trigger', `${quote(t)} is too short. Use at least 3 characters.`);

    const ALLOWED_PLUGINS = new Set(['bag_unpack', 'pivot', 'narrow', 'autocluster', 'basket', 'diffpatterns']);
    const INCIDENT_VARS = new Set((catalog.queryVariables || []).map(v => v.name));
    const stripKql = query => {
      let out = '';
      for (let i = 0; i < query.length;) {
        if ((query.startsWith('```', i) || query.startsWith('~~~', i))) {
          const end = query.indexOf(query.slice(i, i + 3), i + 3);
          if (end >= 0) { out += '""'; i = end + 3; continue; }
        }
        if (query[i] === '@' && (query[i + 1] === '"' || query[i + 1] === '\'')) {
          const q = query[i + 1];
          let j = i + 2;
          while (j < query.length) {
            if (query[j] === q) { if (query[j + 1] === q) { j += 2; continue; } break; }
            j++;
          }
          if (j < query.length) { out += '""'; i = j + 1; continue; }
        }
        if (query[i] === '"' || query[i] === '\'') {
          const q = query[i];
          let j = i + 1;
          while (j < query.length && query[j] !== '\r' && query[j] !== '\n') {
            if (query[j] === '\\' && j + 1 < query.length) { j += 2; continue; }
            if (query[j] === q) break;
            j++;
          }
          if (j < query.length && query[j] === q) { out += '""'; i = j + 1; continue; }
        }
        if (query[i] === '/' && query[i + 1] === '/') {
          i += 2;
          while (i < query.length && query[i] !== '\r' && query[i] !== '\n') i++;
          continue;
        }
        out += query[i++];
      }
      return out;
    };
    const splitStatements = cleaned => {
      const statements = [];
      let paren = 0, brace = 0, bracket = 0, start = 0;
      for (let i = 0; i < cleaned.length; i++) {
        const c = cleaned[i];
        if (c === '(') paren++;
        else if (c === ')' && paren > 0) paren--;
        else if (c === '{') brace++;
        else if (c === '}' && brace > 0) brace--;
        else if (c === '[') bracket++;
        else if (c === ']' && bracket > 0) bracket--;
        else if (c === ';' && paren === 0 && brace === 0 && bracket === 0) {
          statements.push(cleaned.slice(start, i).trim());
          start = i + 1;
        }
      }
      statements.push(cleaned.slice(start).trim());
      return statements.filter(Boolean);
    };
    const checkQuery = (where, raw) => {
      const query = Array.isArray(raw) ? raw.join('\n') : String(raw ?? '');
      if (!query.trim()) { add(where, 'The lookup needs a query.'); return; }
      if (query.length > 8000) add(where, `The query is ${query.length} characters. The most is 8000.`);
      const cleaned = stripKql(query);
      if (!cleaned.trim()) { add(where, 'The query has nothing to run.'); return; }
      if (cleaned.trimEnd().endsWith(';')) add(where, 'Remove the semicolon at the end of the query.');
      const statements = splitStatements(cleaned);
      if (statements.some(s => s.startsWith('.'))) add(where, "The query can't be a management command (starting with a dot).");
      if (statements.length > 1 && statements.slice(0, -1).some(s => !/^let\s/i.test(s))) add(where, 'Only let statements can come before a semicolon; the lookup must be a single query.');
      if (statements.some(s => /^(set|alias|declare|restrict)\b/i.test(s))) add(where, "The query can't use set, alias, declare, or restrict statements.");
      const outside = /\b(externaldata|external_data|external_table|stored_query_result|http_request|http_request_post|cluster|workspace|database|app|adx|arg)\s*\(|\b(externaldata|external_data|macro-expand)\b/i.exec(cleaned);
      if (outside) add(where, `The query can't use ${outside[0].replace(/\($/, '').trim()}: lookups only read this tenant's own Defender and Sentinel tables.`);
      for (const m of cleaned.matchAll(/\bevaluate\b(?:\s+hint\.[\w.]+\s*=\s*(?:""|[^\s(,)]+))*\s*(\w+)?/gi)) {
        const plugin = m[1] || '';
        if (!plugin) add(where, "The query can't use evaluate without one of the allowed plugins.");
        else if (!ALLOWED_PLUGINS.has(plugin.toLowerCase())) add(where, `The query can't use the ${plugin} plugin.`);
      }
      for (const m of cleaned.matchAll(/\blet\s+(\w+)\b/gi)) {
        if (INCIDENT_VARS.has(m[1])) add(where, `${quote(m[1])} is filled in from the incident, so the query can't define it with let.`);
      }
    };

    const lookups = new Set();
    (p.lookups || []).forEach((l, i) => {
      if (!/^[a-z][A-Za-z0-9]{0,29}$/.test(l.name || '')) add(`lookup-${i}`, 'The lookup needs a name: letters and numbers, starting with a small letter.');
      else if (lookups.has(l.name)) add(`lookup-${i}`, `Two lookups are called ${quote(l.name)}.`);
      lookups.add(l.name);
      if (l.lookbackHours !== undefined && (!Number.isInteger(l.lookbackHours) || l.lookbackHours < 1 || l.lookbackHours > 720)) {
        add(`lookup-${i}`, 'lookbackHours must be a whole number between 1 and 720.');
      }
      checkQuery(`lookup-${i}`, l.query);
    });

    if (p.limits) {
      if (p.limits.maxRunsPerHour !== undefined && (!Number.isInteger(p.limits.maxRunsPerHour) || p.limits.maxRunsPerHour < 1 || p.limits.maxRunsPerHour > 500)) {
        add('limits', 'maxRunsPerHour must be a whole number between 1 and 500.');
      }
      if (p.limits.approvalMinutes !== undefined && (!Number.isInteger(p.limits.approvalMinutes) || p.limits.approvalMinutes < 5 || p.limits.approvalMinutes > 1440)) {
        add('limits', 'approvalMinutes must be a whole number between 5 and 1440.');
      }
    }

    const checkFact = (where, name) => {
      const m = /^lookup\.([^.]+)\./.exec(name || '');
      if (!factInfo(name)) add(where, name ? `There's no fact called ${quote(name)}.` : 'Choose what to check.');
      else if (m && !lookups.has(m[1])) add(where, `There's no lookup called ${quote(m[1])}.`);
      else return true;
      return false;
    };
    const checkText = (where, text) => { for (const m of String(text || '').matchAll(/\{\{\s*([A-Za-z][\w.]*)\s*\}\}/g)) checkFact(where, m[1]); };
    const checkCondition = (where, c) => {
      if (!('fact' in c)) return [].concat(c.not || c.anyOf || c.allOf || []).forEach(x => checkCondition(where, x));
      if (!checkFact(where, c.fact)) return undefined;
      const op = operatorOf(c);
      if (!op || showValue(c[op]).trim() === '') return add(where, `Say what ${c.fact} should be.`);
      const info = factInfo(c.fact);
      for (const v of [].concat(c[op])) {
        if (info.levels.length && !info.levels.some(l => l.toLowerCase() === String(v).toLowerCase())) add(where, `${c.fact} is ${or(info.levels)}, not ${quote(v)}.`);
        if (info.kind === 'Number' && typeof v !== 'number') add(where, `${c.fact} is a number, not ${quote(v)}.`);
      }
      return undefined;
    };

    if (p.steps.length === 0) add('steps', 'Add at least one step.');
    p.steps.forEach((s, i) => {
      const where = `step-${i}`;
      const action = actions.get(s.do);
      if (!action) return add(where, `Choose what step ${i + 1} does.`);
      if (s.approval === 'automatic' && !action.canBeAutomatic) add(where, `${action.title} always needs approval.`);
      for (const param of action.parameters) {
        const value = s.with?.[param.name];
        if (param.required && (value === undefined || showValue(value).trim() === '')) add(where, `${action.title}: fill in "${label(param.name)}".`);
        if (param.template) checkText(where, value);
      }
      for (const tag of s.do === 'tag-incident' ? s.with?.tags || [] : []) if (/^soar-/i.test(tag)) add(where, "Tags can't start with soar-. The kit uses those itself.");
      for (const c of [].concat(s.when ?? [])) checkCondition(where, c);
      checkText(where, s.because);
      return undefined;
    });
    return found;
  }

  const label = name => name.replace(/([A-Z])/g, ' $1').replace(/^./, c => c.toUpperCase()).toLowerCase().replace(/^./, c => c.toUpperCase());

  // ----- A first test -----

  const satisfies = (c, given) => {
    const op = operatorOf(c);
    const info = factInfo(c.fact);
    const actual = given[c.fact];
    if (actual === undefined || actual === null) return null;
    const wanted = [].concat(c[op]).map(v => String(v).toLowerCase());
    const have = [].concat(actual).map(v => String(v).toLowerCase());
    const rank = v => (info.levels.length ? info.levels.findIndex(l => l.toLowerCase() === v) : Number(v));
    switch (op) {
      case 'is': return have.some(h => wanted.includes(h));
      case 'isNot': return !have.some(h => wanted.includes(h));
      case 'contains': return have.some(h => wanted.some(w => (info.kind === 'List' ? h === w : h.includes(w))));
      case 'doesNotContain': return !have.some(h => wanted.some(w => (info.kind === 'List' ? h === w : h.includes(w))));
      case 'atLeast': return rank(have[0]) >= rank(wanted[0]);
      case 'atMost': return rank(have[0]) <= rank(wanted[0]);
      default: return null;
    }
  };

  const exampleFor = c => {
    const op = operatorOf(c);
    const info = factInfo(c.fact);
    const value = [].concat(c[op])[0];
    const example = info.kind === 'List' ? [value] : value;
    if (op === 'isNot') return info.levels.find(l => l.toLowerCase() !== String(value).toLowerCase()) ?? (info.kind === 'Number' ? Number(value) + 1 : 'something else');
    if (op === 'doesNotContain') return info.kind === 'List' ? [] : 'something else';
    return example;
  };

  /**
   * An example incident that sets the playbook off, with the facts its conditions look for, and what should happen.
   * Null when the conditions are too involved to work out here.
   */
  function writeTest(playbook) {
    const p = clean(playbook);
    const t = p.trigger;
    const whens = p.steps.map(s => readWhen(s.when));
    if (whens.includes(null)) return null;

    const targets = new Set(p.steps.map(s => s.to || actions.get(s.do)?.targets[0].name));
    const has = new Set(t.mustHave || []);
    const scopes = new Set(whens.flatMap(w => w.items.map(c => factInfo(c.fact)?.scope)));
    const incident = { alertName: t.alertNameContains?.[0] ? `Test: ${t.alertNameContains[0]}` : 'Test alert', severity: t.severity?.[0] || 'Medium' };
    if (t.products?.length) incident.products = [t.products[0]];
    if (t.tactics?.length) incident.tactics = [t.tactics[0]];
    if (t.tagged?.length) incident.tags = [t.tagged[0]];
    if (has.has('account') || scopes.has('User') || ['accounts', 'suspiciousInboxRules', 'riskyAppConsents'].some(x => targets.has(x))) incident.accounts = ['alice@contoso.com'];
    if (has.has('device') || scopes.has('Device') || targets.has('devices') || targets.has('filesOnDevices')) incident.devices = ['ws-0042'];
    if (has.has('ip')) incident.ips = ['203.0.113.50'];
    if (has.has('domain')) incident.domains = ['bad.example'];
    if (has.has('url')) incident.urls = ['https://bad.example/login'];
    if (has.has('file') || scopes.has('Indicator') || targets.has('indicators') || targets.has('filesOnDevices')) incident.files = ['87662bc3d60e4200ceaf7aae249d1c343f4b83c9'];
    if (has.has('email') || scopes.has('Email') || targets.has('emails')) incident.emails = [{ from: 'billing@bad.example', to: 'alice@contoso.com', subject: 'Overdue invoice', verdict: ['Phish'] }];
    // An app consent only comes from a real Entra application, which a made-up incident can't have.
    if (has.has('app')) return null;

    const given = {};
    for (const c of whens.flatMap(w => w.items)) if (operatorOf(c) && !(c.fact in given)) given[c.fact] = exampleFor(c);
    if (targets.has('indicators') && !('indicator.threatIntelMatch' in given)) given['indicator.threatIntelMatch'] = true;
    if (targets.has('usersWhoClicked')) given['incident.usersWhoClickedCount'] ??= 1;

    const outcome = { automatic: new Set(), approval: new Set() };
    p.steps.forEach((s, i) => {
      const results = whens[i].items.map(c => satisfies(c, given));
      const runs = whens[i].mode === 'any' && results.length ? results.includes(true) : results.every(r => r === true);
      const mixed = s.do === 'block-indicator' && (incident.ips || incident.domains);
      if (runs && mixed) outcome.approval.add(s.do);
      if (runs) (isAutomatic(s) && !(s.do === 'block-indicator' && given['indicator.threatIntelMatch'] !== true) ? outcome.automatic : outcome.approval).add(s.do);
    });
    const test = { name: 'Everything matches', incident };
    if (Object.keys(given).length) test.given = given;
    test.expect = { automatic: [...outcome.automatic], approval: [...outcome.approval] };
    return test;
  }

  // ----- Handing it over -----

  /** GitHub's "new file" page with everything filled in. Null when the playbook is too long for a link. */
  function newFileUrl(repo, playbook) {
    if (!/^[\w.-]+\/[\w.-]+$/.test(repo)) return null;
    const p = clean(playbook);
    const url = `https://github.com/${repo}/new/main/playbooks?${new URLSearchParams({ filename: `${p.id}.json`, value: toJson(p) })}`;
    return url.length <= 7500 ? url : null;
  }

  return {
    catalog, actions, facts, OPERATORS, blank, slug, factInfo, operatorsFor, operatorOf, readWhen, writeWhen, parseValue, showValue,
    clean, toJson, explainTrigger, explainStep, problems, isAutomatic, writeTest, newFileUrl, label,
  };
});
