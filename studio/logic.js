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
  const OPERATOR_NAMES = Object.keys(OPERATORS);
  const BY_KIND = {
    Text: ['is', 'isNot', 'contains', 'doesNotContain'],
    List: ['contains', 'doesNotContain'],
    Number: ['atLeast', 'atMost', 'is', 'isNot'],
    Level: ['is', 'atLeast', 'atMost', 'isNot'],
    YesNo: ['is'],
  };
  const KEY_ORDER = ['$schema', 'id', 'name', 'description', 'owner', 'trigger', 'lookups', 'steps', 'limits', 'tests'];
  const STEP_ORDER = ['do', 'to', 'when', 'ifUnknown', 'approval', 'because', 'with'];
  const TRIGGER_KEYS = new Set(['everyIncident', 'alertNameContains', 'severity', 'products', 'tactics', 'mustHave', 'tagged', 'notTagged']);
  const LOOKUP_KEYS = ['name', 'source', 'query', 'lookbackHours', 'show'];
  const LIMIT_KEYS = ['maxRunsPerHour', 'approvalMinutes'];
  const CONDITION_KEYS = ['fact', 'anyOf', 'allOf', 'not', ...OPERATOR_NAMES];
  const RESERVED_IDS = new Set(['notify', 'rollback', 'catalog']);
  const INDICATOR_TYPES = new Set(['ip', 'domain', 'url', 'file']);
  const MAX_STEPS = 20;
  const MAX_LOOKUPS = 5;
  const MAX_ROWS = 1000;
  const MAX_CONDITION_DEPTH = 4;

  // As the engine's InvisibleText. Names copied from Teams or Word often bring one along, and then match nothing.
  const invisible = (text, name = false) => {
    const found = (name ? /(?![\t\r\n ])[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Zs}]/u : /(?![\t\r\n])[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u).exec(text);
    return found && `U+${found[0].codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}`;
  };
  const isPlainObject = v => !!v && typeof v === 'object' && !Array.isArray(v);
  const isGuid = v => typeof v === 'string' && /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(v);
  const isDomain = v => typeof v === 'string' && v.length > 0 && v.length <= 253 && /^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z][A-Za-z0-9-]{0,62}$/.test(v);
  const isEmail = v => {
    if (typeof v !== 'string' || v.length > 256) return false;
    const at = v.indexOf('@');
    if (at <= 0 || at !== v.lastIndexOf('@') || at === v.length - 1) return false;
    return /^[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]{1,64}$/.test(v.slice(0, at)) && isDomain(v.slice(at + 1));
  };
  const isUserTarget = v => isGuid(v) || isEmail(v);
  const isDecimalText = t => /^[+-]?(?:\d+\.?\d*|\.\d+)$/.test(t) && Number.isFinite(Number(t));
  const isFiniteNumber = v => (typeof v === 'number' && Number.isFinite(v)) || (typeof v === 'string' && isDecimalText(v.trim()));
  const hasControlChars = s => /[\x00-\x1f\x7f]/.test(s);

  const blank = () => ({
    $schema: '../schemas/playbook.schema.json', id: '', name: '', description: '', owner: '',
    trigger: {}, steps: [],
  });

  const slug = name => String(name ?? '').toLowerCase().normalize('NFKD').replace(/\p{M}/gu, '').replace(/[^a-z0-9]+/g, '-').replace(/^[^a-z]+|-+$/g, '').slice(0, 50).replace(/-+$/, '');

  // Facts a lookup adds: its row count, and any column the playbook already mentions.
  function factInfo(name) {
    if (typeof name !== 'string') return null;
    if (facts.has(name)) return facts.get(name);
    const m = /^lookup\.([a-z][A-Za-z0-9]{0,29})\.([A-Za-z_][A-Za-z0-9_]*)$/.exec(name);
    if (!m) return null;
    return m[2] === 'rows'
      ? { name, kind: 'Number', scope: 'Incident', source: null, levels: [], example: '1', description: `How many rows ${m[1]} found.` }
      // A column can be a number or text, so offer both kinds of comparison.
      : { name, kind: 'Column', scope: 'Incident', source: null, levels: [], example: '1', description: `${m[2]} from the first row of ${m[1]}.` };
  }

  const operatorsFor = name => {
    const kind = factInfo(name)?.kind;
    return kind === 'Column' ? ['atLeast', 'atMost', 'is', 'isNot', 'contains', 'doesNotContain'] : BY_KIND[kind] || [];
  };

  const operatorOf = c => (isPlainObject(c) ? OPERATOR_NAMES.find(o => o in c) : undefined);

  /** A step's when as a flat list the form can show, or null when it has groups inside groups. */
  function readWhen(when) {
    if (when === undefined) return { mode: 'all', items: [] };
    const flat = list => list.every(c => isPlainObject(c) && 'fact' in c);
    if (Array.isArray(when)) return flat(when) ? { mode: 'all', items: when } : null;
    if (!isPlainObject(when)) return null;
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
    const raw = String(text ?? '');
    const kind = factInfo(factName)?.kind;
    const one = t => {
      const trimmed = t.trim();
      if (kind === 'YesNo') return trimmed === '' ? '' : trimmed === 'true';
      if ((kind === 'Number' || kind === 'Column') && trimmed !== '' && isDecimalText(trimmed)) return Number(trimmed);
      return trimmed;
    };
    if (kind === 'YesNo' || operator === 'atLeast' || operator === 'atMost') return one(raw);
    const parts = raw.split(',').map(p => p.trim()).filter(Boolean);
    return parts.length > 1 ? parts.map(one) : one(raw);
  }

  const showValue = v => (Array.isArray(v) ? v.join(', ') : String(v ?? ''));

  /** The playbook ready to save: tidy key order, and nothing empty left behind. Never drops something it doesn't know. */
  function clean(playbook) {
    if (!isPlainObject(playbook)) return blank();
    const ordered = (o, order) => Object.fromEntries([...order.filter(k => k in o), ...Object.keys(o).filter(k => !order.includes(k))].map(k => [k, o[k]]));
    const isEmpty = v => v === undefined || v === '' || (Array.isArray(v) && v.length === 0) || (isPlainObject(v) && Object.keys(v).length === 0);
    const trim = o => Object.fromEntries(Object.entries(o).filter(([, v]) => !isEmpty(v)));
    const result = ordered(playbook, KEY_ORDER);
    result.trigger = isPlainObject(result.trigger) ? trim(result.trigger) : {};
    if (result.trigger.everyIncident === false) delete result.trigger.everyIncident;
    result.steps = Array.isArray(result.steps) ? result.steps.map(s => {
      if (!isPlainObject(s)) return s;
      const step = trim(ordered(s, STEP_ORDER));
      if (isPlainObject(step.with)) {
        step.with = trim(step.with);
        if (Object.keys(step.with).length === 0) delete step.with;
      }
      const action = actions.get(step.do);
      if (action && step.to === action.targets[0].name) delete step.to;
      if (step.when === undefined) delete step.ifUnknown;
      return step;
    }) : [];
    if (Array.isArray(result.lookups)) result.lookups = result.lookups.map(l => (isPlainObject(l) ? trim(l) : l));
    if (isPlainObject(result.limits)) result.limits = trim(result.limits);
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
    if (!isPlainObject(c)) return '?';
    if ('fact' in c) {
      const op = operatorOf(c);
      return `${c.fact} ${OPERATORS[op] || '?'} ${or([].concat(op ? c[op] : '?').map(String))}`;
    }
    if (c.not !== undefined) return `not (${explainWhen(c.not)})`;
    const list = Array.isArray(c.anyOf) ? c.anyOf : Array.isArray(c.allOf) ? c.allOf : [];
    return `(${list.map(explainCondition).join(c.anyOf ? ' or ' : ' and ')})`;
  }

  function explainWhen(when) {
    if (Array.isArray(when)) return when.map(explainCondition).join(' and ');
    return explainCondition(when).replace(/^\((.*)\)$/s, '$1');
  }

  function explainTrigger(t) {
    if (!isPlainObject(t)) return [];
    if (t.everyIncident) return ['every incident'];
    const lines = [];
    if (Array.isArray(t.alertNameContains) && t.alertNameContains.length) lines.push(`it has an alert with ${or(t.alertNameContains.map(quote))} in its name`);
    if (Array.isArray(t.severity) && t.severity.length) lines.push(`the severity is ${or(t.severity)}`);
    if (Array.isArray(t.products) && t.products.length) lines.push(`an alert comes from ${or(t.products)}`);
    if (Array.isArray(t.tactics) && t.tactics.length) lines.push(`an alert has the tactic ${or(t.tactics)}`);
    if (Array.isArray(t.mustHave) && t.mustHave.length) lines.push(`it has ${t.mustHave.map(e => (/^[aei]/.test(e) ? `an ${e}` : `a ${e}`)).join(' and ')} on it`);
    if (Array.isArray(t.tagged) && t.tagged.length) lines.push(`it's tagged ${or(t.tagged.map(quote))}`);
    if (Array.isArray(t.notTagged) && t.notTagged.length) lines.push(`it isn't tagged ${or(t.notTagged.map(quote))}`);
    return lines;
  }

  /** Gives a step another action. The old action's settings go. So does "ask", when the new action never asks anyone. */
  function changeAction(step, name) {
    step.do = name;
    delete step.with; delete step.to; delete step.approval;
    if (step.ifUnknown === 'ask' && actions.get(name)?.notifyOnly) delete step.ifUnknown;
  }

  const isAutomatic = step => {
    const action = isPlainObject(step) ? actions.get(step.do) : null;
    return !!action && action.canBeAutomatic && step.approval !== 'required';
  };

  function explainStep(step) {
    if (!isPlainObject(step)) return 'Unknown action ""';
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
    if (!isPlainObject(playbook)) return [{ where: 'about', message: 'A playbook must be a JSON object.' }];
    const p = clean(playbook);
    const found = [];
    const add = (where, message) => found.push({ where, message });
    // The responder refuses a setting it doesn't know. A misspelt "when" would otherwise read as a step that always runs.
    const checkKeys = (where, o, allowed) => { for (const k of Object.keys(o)) if (!allowed.includes(k)) add(where, `${quote(k)} isn't a setting here.`); };

    const checkVisible = (where, values) => {
      for (const v of [].concat(values)) {
        const odd = typeof v === 'string' && invisible(v, true);
        if (odd) add(where, `${quote(v)} has an invisible character in it (${odd}), so it would never match. Type it again instead of pasting it.`);
      }
    };

    checkKeys('about', p, KEY_ORDER);
    if (!p.name || typeof p.name !== 'string' || !p.name.trim()) add('about', 'Give it a name.');
    else if (p.name.trim().length > 100) add('about', `Name is ${p.name.trim().length} characters. The most is 100.`);
    if ((p.name || p.id) && (typeof p.id !== 'string' || !/^[a-z][a-z0-9]*(-[a-z0-9]+)*$/.test(p.id))) {
      add('about', 'The id must be lower-case words joined with hyphens.');
    } else if (typeof p.id === 'string' && p.id.length > 50) {
      add('about', `The id is ${p.id.length} characters. The most is 50.`);
    }
    if (typeof p.id === 'string' && (/^respond-/.test(p.id) || RESERVED_IDS.has(p.id))) {
      add('about', `The id ${quote(p.id)} is one the kit uses itself.`);
    }
    if (!p.description || typeof p.description !== 'string' || !p.description.trim()) add('about', 'Say what it does, for the person who gets the alert.');
    else if (p.description.trim().length > 1000) add('about', `Description is ${p.description.trim().length} characters. The most is 1000.`);
    if (!p.owner || typeof p.owner !== 'string' || !p.owner.trim()) add('about', 'Say who owns it.');
    else if (p.owner.trim().length > 200) add('about', `Owner is ${p.owner.trim().length} characters. The most is 200.`);

    if (playbook.trigger !== undefined && !isPlainObject(playbook.trigger)) {
      add('trigger', 'trigger must be an object.');
    } else {
      const { notTagged, everyIncident, ...rest } = p.trigger;
      if (rest.titleContains !== undefined) add('trigger', 'titleContains is now alertNameContains. Defender renames incidents, so a title can\'t be relied on.');
      for (const k of Object.keys(p.trigger)) {
        if (k !== 'titleContains' && !TRIGGER_KEYS.has(k)) add('trigger', `${quote(k)} isn't a trigger setting.`);
      }
      for (const k of Object.keys(p.trigger).filter(x => x !== 'everyIncident' && TRIGGER_KEYS.has(x))) {
        checkVisible('trigger', p.trigger[k]);
        if (!Array.isArray(p.trigger[k])) add('trigger', `${quote(k)} must be a list.`);
        else if (['products', 'tagged', 'notTagged'].includes(k) && p.trigger[k].some(v => typeof v !== 'string' || !v.trim())) add('trigger', `Everything in ${quote(k)} must be text, and not empty.`);
      }
      const narrowingKeys = Object.keys(rest).filter(k => TRIGGER_KEYS.has(k));
      if (everyIncident !== undefined && typeof everyIncident !== 'boolean') add('trigger', '"everyIncident" must be true or false.');
      if (!everyIncident && narrowingKeys.length === 0) add('trigger', 'Say which incidents it runs for.');
      if (everyIncident === true && narrowingKeys.length > 0) add('trigger', '"Every incident" is on, so the other choices would never matter. Turn one of them off.');
      for (const t of Array.isArray(p.trigger.alertNameContains) ? p.trigger.alertNameContains : []) {
        if (typeof t !== 'string' || t.trim().length < 3) add('trigger', `${quote(String(t))} is too short. Use at least 3 characters.`);
      }
      const severitiesLower = new Set((catalog.severities || []).map(s => s.toLowerCase()));
      for (const s of Array.isArray(p.trigger.severity) ? p.trigger.severity : []) {
        if (typeof s !== 'string' || !severitiesLower.has(s.toLowerCase())) add('trigger', `severity is ${or(catalog.severities || [])}, not ${quote(String(s))}.`);
      }
      const tacticsLower = new Set((catalog.tactics || []).map(t => t.toLowerCase()));
      for (const t of Array.isArray(p.trigger.tactics) ? p.trigger.tactics : []) {
        if (typeof t !== 'string' || !tacticsLower.has(t.toLowerCase())) add('trigger', `${quote(String(t))} isn't a MITRE tactic Sentinel uses.`);
      }
      const entitySet = new Set(catalog.entities || []);
      for (const e of Array.isArray(p.trigger.mustHave) ? p.trigger.mustHave : []) {
        if (typeof e !== 'string' || !entitySet.has(e)) add('trigger', `mustHave ${quote(String(e))} isn't something an incident can have. Use ${or(catalog.entities || [])}.`);
      }
    }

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
          while (j < query.length && query[j] !== '\r' && query[j] !== '\n') {
            if (query[j] === q) { if (query[j + 1] === q) { j += 2; continue; } break; }
            j++;
          }
          if (j < query.length && query[j] === q) { out += '""'; i = j + 1; continue; }
        }
        if (query[i] === '"' || query[i] === '\'') {
          const q = query[i];
          let j = i + 1;
          while (j < query.length && query[j] !== '\r' && query[j] !== '\n') {
            if (query[j] === '\\' && j + 1 < query.length && query[j + 1] !== '\r' && query[j + 1] !== '\n') { j += 2; continue; }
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
      // To the KQL parser some of these are a space, or the end of a line and of the comment on it.
      const odd = invisible(query);
      if (odd) add(where, `The query has an invisible character in it (${odd}). Delete it, or type the line again.`);
      const cleaned = stripKql(query);
      if (!cleaned.trim()) { add(where, 'The query has nothing to run.'); return; }
      if (cleaned.trimEnd().endsWith(';')) add(where, 'Remove the semicolon at the end of the query.');
      const statements = splitStatements(cleaned);
      if (statements.some(s => s.startsWith('.'))) add(where, "The query can't be a management command (starting with a dot).");
      if (statements.length > 1 && statements.slice(0, -1).some(s => !/^let\s/i.test(s))) add(where, 'Only let statements can come before a semicolon; the lookup must be a single query.');
      if (statements.some(s => /^(set|alias|declare|restrict)\b/i.test(s))) add(where, "The query can't use set, alias, declare, or restrict statements.");
      const outside = /\b(externaldata|external_data|external_table|stored_query_result|http_request|http_request_post|cluster|workspace|resource|database|app|adx|arg)\s*\(|\b(externaldata|external_data|macro-expand)\b/i.exec(cleaned);
      if (outside) add(where, `The query can't use ${outside[0].replace(/\($/, '').trim()}: lookups only read this tenant's own Defender and Sentinel tables.`);
      if (/\]\s*\(/.test(cleaned)) add(where, "The query can't call a function by a name in [brackets]. Write the name by itself.");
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
    if (playbook.lookups !== undefined && !Array.isArray(playbook.lookups)) {
      add('lookups', 'lookups must be a list.');
    } else {
      if ((p.lookups || []).length > MAX_LOOKUPS) add('lookups', `At most ${MAX_LOOKUPS} lookups.`);
      (p.lookups || []).forEach((l, i) => {
        if (!isPlainObject(l)) { add(`lookup-${i}`, 'A lookup must be an object.'); return; }
        checkKeys(`lookup-${i}`, l, LOOKUP_KEYS);
        if (l.show !== undefined && typeof l.show !== 'boolean') add(`lookup-${i}`, '"show" must be true or false.');
        if (typeof l.name !== 'string' || !/^[a-z][A-Za-z0-9]{0,29}$/.test(l.name)) {
          add(`lookup-${i}`, 'The lookup needs a name: letters and numbers, starting with a small letter.');
        } else if (lookups.has(l.name)) {
          add(`lookup-${i}`, `Two lookups are called ${quote(l.name)}.`);
        } else {
          lookups.add(l.name);
        }
        if (typeof l.source !== 'string' || !['defender', 'sentinel'].includes(l.source.toLowerCase())) {
          add(`lookup-${i}`, '"source" must be defender or sentinel.');
        }
        if (l.lookbackHours !== undefined && (!Number.isInteger(l.lookbackHours) || l.lookbackHours < 1 || l.lookbackHours > 720)) {
          add(`lookup-${i}`, 'lookbackHours must be a whole number between 1 and 720.');
        }
        checkQuery(`lookup-${i}`, l.query);
      });
    }

    if (playbook.limits !== undefined && !isPlainObject(playbook.limits)) {
      add('limits', 'limits must be an object.');
    } else if (p.limits) {
      checkKeys('limits', p.limits, LIMIT_KEYS);
      if (p.limits.maxRunsPerHour !== undefined && (!Number.isInteger(p.limits.maxRunsPerHour) || p.limits.maxRunsPerHour < 1 || p.limits.maxRunsPerHour > 500)) {
        add('limits', 'maxRunsPerHour must be a whole number between 1 and 500.');
      }
      if (p.limits.approvalMinutes !== undefined && (!Number.isInteger(p.limits.approvalMinutes) || p.limits.approvalMinutes < 5 || p.limits.approvalMinutes > 1440)) {
        add('limits', 'approvalMinutes must be a whole number between 5 and 1440.');
      }
    }

    const checkFact = (where, name) => {
      const m = /^lookup\.([^.]+)\./.exec(typeof name === 'string' ? name : '');
      if (!factInfo(name)) add(where, name ? `There's no fact called ${quote(String(name))}.` : 'Choose what to check.');
      else if (m && !lookups.has(m[1])) add(where, `There's no lookup called ${quote(m[1])}.`);
      else return true;
      return false;
    };
    const checkText = (where, text) => { for (const m of String(text || '').matchAll(/\{\{\s*([A-Za-z][\w.]*)\s*\}\}/g)) checkFact(where, m[1]); };
    const checkConditions = (where, raw, depth, targetName) => {
      if (depth > MAX_CONDITION_DEPTH) { add(where, 'These conditions are nested too deeply. Split the step into two.'); return; }
      if (Array.isArray(raw)) {
        if (raw.length === 0) { add(where, 'This list of conditions is empty.'); return; }
        raw.forEach(x => checkCondition(where, x, depth, targetName));
        return;
      }
      checkCondition(where, raw, depth, targetName);
    };
    const checkCondition = (where, c, depth, targetName) => {
      if (!isPlainObject(c)) { add(where, 'A condition must be an object.'); return; }
      checkKeys(where, c, CONDITION_KEYS);
      const kinds = ['fact', 'anyOf', 'allOf', 'not'].filter(k => k in c);
      if (kinds.length !== 1) {
        add(where, kinds.length === 0 ? 'A condition needs "fact", "anyOf", "allOf" or "not".' : `Use only one of ${or(kinds)} in a condition.`);
        return;
      }
      const ops = OPERATOR_NAMES.filter(o => o in c);
      if (kinds[0] !== 'fact') {
        if (ops.length > 0) { add(where, `${quote(ops[0])} goes next to a "fact", not next to ${quote(kinds[0])}.`); return; }
        if (kinds[0] === 'not') { checkConditions(where, c.not, depth + 1, targetName); return; }
        if (!Array.isArray(c[kinds[0]])) { add(where, `${quote(kinds[0])} must be a list of conditions.`); return; }
        checkConditions(where, c[kinds[0]], depth + 1, targetName);
        return;
      }
      if (!checkFact(where, c.fact)) return;
      const info = factInfo(c.fact);
      if (['usersWhoClicked', 'usersWhoOpened'].includes(targetName) && info.scope === 'User' && info.source) {
        add(where, `${c.fact} is only looked up for accounts on the incident, not for ${targetName}.`);
      }
      if (ops.length === 0) { add(where, `Say what ${c.fact} should be.`); return; }
      if (ops.length > 1) { add(where, `Use only one of ${or(ops)}. Add a second condition for the other.`); return; }
      const op = ops[0];
      const rawVal = c[op];
      if (rawVal === undefined || rawVal === null || (Array.isArray(rawVal) && rawVal.length === 0) || showValue(rawVal).trim() === '') {
        add(where, `Say what ${c.fact} should be.`);
        return;
      }
      const allowedOps = operatorsFor(c.fact);
      if (!allowedOps.includes(op)) {
        add(where, `${quote(op)} doesn't work with ${c.fact}. Use ${or(allowedOps)}.`);
        return;
      }
      const vals = [].concat(rawVal);
      if (vals.some(v => v === null || typeof v === 'object')) { add(where, `Compare ${c.fact} with text, a number, true or false, or a list of them.`); return; }
      if ((op === 'atLeast' || op === 'atMost') && vals.length !== 1) {
        add(where, `${quote(op)} takes one value.`);
        return;
      }
      checkVisible(where, vals);
      for (const v of vals) {
        // Every text contains the empty one, so "contains" would be true for everybody.
        if (typeof v === 'string' && !v.trim()) {
          add(where, `One of the values for ${c.fact} is empty. Remove it.`);
        } else if (info.kind === 'YesNo' && typeof v !== 'boolean') {
          add(where, `${c.fact} is yes or no, so compare it with true or false (no quotes), not ${quote(String(v))}.`);
        } else if (info.kind === 'Number' && (typeof v !== 'number' || !Number.isFinite(v))) {
          add(where, `${c.fact} is a number, not ${quote(String(v))}.`);
        } else if (/^lookup\.[^.]+\.rows$/.test(c.fact) && v > MAX_ROWS) {
          add(where, `Rows are only counted up to ${MAX_ROWS}, so ${c.fact} can't be compared with ${v}. Count them in the query with summarize, and check that column.`);
        } else if (info.kind === 'Column' && (op === 'atLeast' || op === 'atMost') && !isFiniteNumber(v)) {
          add(where, `${c.fact} is a number, not ${quote(String(v))}.`);
        } else if (info.levels.length && !info.levels.some(l => l.toLowerCase() === String(v).toLowerCase())) {
          add(where, `${c.fact} is ${or(info.levels)}, not ${quote(String(v))}.`);
        } else if (c.fact === 'indicator.type' && !INDICATOR_TYPES.has(String(v))) {
          add(where, `indicator.type is one of ip, domain, url or file, not ${quote(String(v))}.`);
        }
      }
    };

    if (p.steps.length === 0) add('steps', 'Add at least one step.');
    if (p.steps.length > MAX_STEPS) add('steps', `At most ${MAX_STEPS} steps. Split it into two playbooks.`);
    p.steps.forEach((s, i) => {
      const where = `step-${i}`;
      if (!isPlainObject(s)) { add(where, `Step ${i + 1} must be an object.`); return; }
      checkKeys(where, s, STEP_ORDER);
      const action = actions.get(s.do);
      if (!action) { add(where, `Choose what step ${i + 1} does.`); return; }
      const targetName = s.to || action.targets[0].name;
      if (s.to !== undefined && !action.targets.some(t => t.name === s.to)) {
        add(where, `${action.title}: ${quote(String(s.to))} isn't a valid target.`);
      }
      if (s.approval !== undefined && !['automatic', 'required'].includes(s.approval)) {
        add(where, `"approval" can't be ${quote(String(s.approval))}. Use automatic or required.`);
      }
      if (s.approval === 'automatic' && !action.canBeAutomatic) add(where, `${action.title} always needs approval.`);
      if (s.approval === 'required' && action.notifyOnly) add(where, `${action.title} changes nothing, so it never waits for approval.`);
      if (s.ifUnknown !== undefined && !['skip', 'ask'].includes(s.ifUnknown)) {
        add(where, `"ifUnknown" can't be ${quote(String(s.ifUnknown))}. Use skip or ask.`);
      }
      if (s.ifUnknown === 'ask' && action.notifyOnly) add(where, `${action.title} never waits for approval, so "ifUnknown" can't be "ask".`);
      if (s.with !== undefined && !isPlainObject(s.with)) {
        add(where, '"with" must be an object.');
      } else {
        checkKeys(where, s.with || {}, action.parameters.map(x => x.name));
        for (const param of action.parameters) {
          const value = s.with?.[param.name];
          if (param.required && (value === undefined || showValue(value).trim() === '')) {
            add(where, `${action.title}: fill in "${label(param.name)}".`);
            continue;
          }
          if (value === undefined) continue;
          if (param.kind === 'Choice' && !param.choices.some(ch => ch.toLowerCase() === String(value).toLowerCase())) {
            add(where, `${action.title}: "${param.name}" must be ${or(param.choices)}, not ${quote(String(value))}.`);
          } else if (param.kind === 'YesNo' && typeof value !== 'boolean') {
            add(where, `${action.title}: "${param.name}" must be true or false.`);
          } else if (param.kind === 'List') {
            if (!Array.isArray(value)) add(where, `${action.title}: "${param.name}" must be a list.`);
            checkVisible(where, value);
          } else if (param.kind === 'Text') {
            if (typeof value !== 'string') {
              add(where, `${action.title}: "${param.name}" must be text.`);
            } else {
              const maxLen = s.do === 'add-incident-task' && param.name === 'description' ? 3000 : 1000;
              if (value.trim().length > maxLen) add(where, `${action.title}: "${param.name}" is ${value.trim().length} characters. The most is ${maxLen}.`);
              if (param.template) checkText(where, value);
              else if (/\{\{\s*[A-Za-z][\w.]*\s*\}\}/.test(value)) add(where, `${action.title}: placeholders like {{user.name}} don't work in "${param.name}".`);
            }
          }
        }
        if (s.do === 'notify-teams' && Array.isArray(s.with?.emailTo)) {
          for (const addr of s.with.emailTo) if (!isEmail(addr)) add(where, `emailTo ${quote(String(addr))} isn't an email address.`);
        }
        if (s.do === 'tag-incident' && Array.isArray(s.with?.tags)) {
          for (const tag of s.with.tags) {
            if (typeof tag !== 'string' || /^soar-/i.test(tag)) add(where, "Tags can't start with soar-. The kit uses those itself.");
            else if (tag.length === 0 || tag.length > 100 || tag.includes(',') || hasControlChars(tag)) add(where, `The tag ${quote(tag)} isn't allowed (1 to 100 characters, no commas or control characters).`);
          }
        }
        if (s.do === 'assign-incident' && typeof s.with?.owner === 'string' && s.with.owner.trim() && !isUserTarget(s.with.owner.trim())) {
          add(where, `owner ${quote(s.with.owner)} must be a sign-in name (name@domain) or an Entra object ID.`);
        }
      }
      if (s.when !== undefined) checkConditions(where, s.when, 1, targetName);
      else if (isPlainObject(playbook.steps?.[i]?.when)) add(where, 'A condition needs "fact", "anyOf", "allOf" or "not".');
      if (s.because !== undefined && typeof s.because !== 'string') add(where, 'The reason must be text.');
      if (typeof s.because === 'string' && s.because.trim().length > 500) add(where, `Reason is ${s.because.trim().length} characters. The most is 500.`);
      checkText(where, s.because);
    });
    // Tests written before the steps were changed. The pull request check refuses these.
    for (const t of (Array.isArray(p.tests) ? p.tests : []).filter(isPlainObject)) {
      const expected = isPlainObject(t.expect) ? ['automatic', 'approval'].flatMap(k => (Array.isArray(t.expect[k]) ? t.expect[k] : [])) : [];
      const gone = [
        ...[...new Set(expected)].filter(a => !p.steps.some(s => isPlainObject(s) && s.do === a)).map(a => `expects ${quote(a)}, and no step does that now`),
        ...Object.keys(isPlainObject(t.given) ? t.given : {}).filter(f => /^lookup\./.test(f) && !(Array.isArray(p.lookups) ? p.lookups : []).some(l => isPlainObject(l) && f.startsWith(`lookup.${l.name}.`)))
          .map(f => `uses ${quote(f)}, and that lookup is gone`),
      ];
      for (const why of gone) add('tests', `The test ${quote(t.name)} ${why}. Remove the tests, then write a new one.`);
    }
    return found;
  }

  const label = name => name.replace(/([A-Z])/g, ' $1').replace(/^./, c => c.toUpperCase()).toLowerCase().replace(/^./, c => c.toUpperCase());

  // ----- A first test -----

  const satisfies = (c, given) => {
    const op = operatorOf(c);
    const info = factInfo(c.fact);
    if (!op || !info) return null;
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
      case 'atLeast': {
        const a = rank(have[0]), b = rank(wanted[0]);
        return Number.isNaN(a) || Number.isNaN(b) || (info.levels.length && (a < 0 || b < 0)) ? null : a >= b;
      }
      case 'atMost': {
        const a = rank(have[0]), b = rank(wanted[0]);
        return Number.isNaN(a) || Number.isNaN(b) || (info.levels.length && (a < 0 || b < 0)) ? null : a <= b;
      }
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
    for (const c of whens.flatMap(w => w.items)) if (operatorOf(c) && factInfo(c.fact) && !(c.fact in given)) given[c.fact] = exampleFor(c);
    if (targets.has('indicators') && !('indicator.threatIntelMatch' in given)) given['indicator.threatIntelMatch'] = true;
    if (targets.has('usersWhoClicked')) given['incident.usersWhoClickedCount'] ??= 1;
    if (targets.has('usersWhoOpened')) given['incident.usersWhoOpenedCount'] ??= 1;

    const outcome = { automatic: new Set(), approval: new Set() };
    const seen = new Set();
    p.steps.forEach((s, i) => {
      const results = whens[i].items.map(c => satisfies(c, given));
      const runs = whens[i].mode === 'any' && results.length ? results.includes(true) : results.every(r => r === true);
      if (!runs) return;
      const targetName = s.to || actions.get(s.do)?.targets[0]?.name || '';
      const key = `${s.do}|${targetName}|${s.with ? JSON.stringify(s.with) : ''}`;
      if (seen.has(key)) return;
      seen.add(key);
      const mixed = s.do === 'block-indicator' && (incident.ips || incident.domains);
      if (mixed) outcome.approval.add(s.do);
      (isAutomatic(s) && !(s.do === 'block-indicator' && given['indicator.threatIntelMatch'] !== true) ? outcome.automatic : outcome.approval).add(s.do);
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
    clean, toJson, explainTrigger, explainStep, problems, isAutomatic, changeAction, writeTest, newFileUrl, label,
  };
});
