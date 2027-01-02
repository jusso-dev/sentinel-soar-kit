// The page. All state is one playbook object; every change redraws from it, so nothing on screen can disagree with the file.
(function () {
  'use strict';
  const L = globalThis.SoarLogic;
  const $ = id => document.getElementById(id);
  const SAVE = 'soar-builder';
  let playbook = L.blank();
  let idTouched = false;
  let simScenario = L.defaultScenario(playbook);
  let simTouched = false;

  // ----- Small DOM helpers. Text is always set as text, never as HTML. -----

  let nextId = 0;
  function el(tag, props = {}, ...children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k.startsWith('on')) node.addEventListener(k.slice(2), v);
      else if (k in node && k !== 'list') node[k] = v;
      else node.setAttribute(k, v);
    }
    node.append(...children.flat().filter(c => c !== null && c !== undefined && c !== false));
    return node;
  }

  function field(label, control, hint) {
    control.id ||= `f${nextId++}`;
    const note = hint ? el('p', { className: 'hint', id: `${control.id}-hint`, textContent: hint }) : null;
    if (note) control.setAttribute('aria-describedby', note.id);
    return el('div', { className: 'field' }, el('label', { htmlFor: control.id, textContent: label }), control, note);
  }

  /** key: a stable name for the control, so the cursor stays where it was after a redraw. */
  const input = (key, value, onchange, props = {}) =>
    el(props.rows ? 'textarea' : 'input', { 'data-key': key, value: value ?? '', oninput: e => { onchange(e.target.value); changed(e.target); }, ...props });

  const select = (key, value, options, onchange) => {
    const s = el('select', { 'data-key': key, onchange: e => { onchange(e.target.value); redraw(); } },
      options.map(o => (o.group ? el('optgroup', { label: o.group }, o.options.map(option)) : option(o))));
    s.value = value ?? '';
    return s;
    function option(o) { return el('option', { value: o.value, textContent: o.text, title: o.title || '' }); }
  };

  function choices(key, legend, options, isOn, onchange, { type = 'checkbox', hint, srLegend } = {}) {
    const caption = legend ? el('legend', { className: 'label', textContent: legend })
      : srLegend ? el('legend', { className: 'sr-only', textContent: srLegend }) : null;
    return el('fieldset', { className: 'field' }, caption, hint && el('p', { className: 'hint', textContent: hint }),
      el('div', { className: 'choices' }, options.map(o => el('label', { title: o.title || '' },
        el('input', { type, name: key, 'data-key': `${key}-${o.value}`, checked: isOn(o.value), disabled: !!o.disabled, onchange: e => { onchange(o.value, e.target.checked); redraw(); } }), o.text))));
  }

  const asOptions = values => values.map(v => ({ value: v, text: v }));
  const words = text => text.split(',').map(t => t.trim()).filter(Boolean);
  const toggle = (list = [], value, on) => (on ? [...new Set([...list, value])] : list.filter(v => v !== value));
  const isPlainObject = v => !!v && typeof v === 'object' && !Array.isArray(v);
  const MAX_OPEN_BYTES = 1024 * 1024;

  function validateOpened(raw) {
    if (!isPlainObject(raw) || !Array.isArray(raw.steps)) throw new Error('it has no steps');
    if (raw.steps.some(s => !isPlainObject(s))) throw new Error('a step is not an object');
    if (raw.trigger !== undefined && !isPlainObject(raw.trigger)) throw new Error('trigger must be an object');
    if (raw.lookups !== undefined && (!Array.isArray(raw.lookups) || raw.lookups.some(l => !isPlainObject(l)))) throw new Error('lookups must be a list of objects');
    if (raw.limits !== undefined && !isPlainObject(raw.limits)) throw new Error('limits must be an object');
    return raw;
  }

  // ----- Sections -----

  function drawAbout() {
    const p = playbook;
    $('about').replaceChildren(
      field('Name', input('name', p.name, v => { p.name = v; if (!idTouched) p.id = L.slug(v); }, { maxLength: 100, placeholder: 'Impossible travel' }), 'People see this in Teams and on the incident.'),
      field('What does it do, and why?', input('description', p.description, v => { p.description = v; }, { rows: 2, maxLength: 1000 })),
      field('Who owns it?', input('owner', p.owner, v => { p.owner = v; }, { maxLength: 200, placeholder: 'SOC team' })),
      field('File name', input('id', p.id, v => { p.id = v; idTouched = v !== ''; }, { maxLength: 50, spellcheck: false }), 'Made from the name. Don\'t change it once the playbook is in use.'));
  }

  function drawTrigger() {
    const t = (playbook.trigger ||= {});
    const list = key => ({ on: v => (t[key] || []).includes(v), set: (v, on) => { t[key] = toggle(t[key], v, on); } });
    const pick = (key, legend, values, more) => { const l = list(key); return choices(key, legend, asOptions(values), l.on, l.set, more); };
    const text = (key, label, hint, placeholder) => field(label, input(key, (t[key] || []).join(', '), v => { t[key] = words(v); }, { placeholder }), hint);
    const names = text('alertNameContains', 'Words in the alert\'s name', 'Separate with commas. Capitals don\'t matter. Use the name of the alert or its analytics rule, not the incident\'s title: Defender changes titles.', 'impossible travel, atypical travel');
    // A product this release doesn't list (typed in the JSON) still shows, so it can be seen and removed.
    const products = [...new Set([...L.catalog.products, ...(t.products || [])])];
    $('trigger').replaceChildren(
      choices('every', '', [{ value: 'every', text: 'Every incident' }], () => !!t.everyIncident, (_, on) => { t.everyIncident = on; }, { srLegend: 'Match scope' }),
      ...(t.everyIncident ? [] : [
        names,
        pick('severity', 'Severity', L.catalog.severities),
        pick('products', 'Raised by', products),
        pick('mustHave', 'It must have', L.catalog.entities, { hint: 'It needs all of these. Choose what your steps act on.' }),
        el('details', { open: !!(t.tactics?.length || t.tagged?.length || t.notTagged?.length), ontoggle: () => {} }, el('summary', { textContent: 'More' }),
          pick('tactics', 'MITRE tactic', L.catalog.tactics), text('tagged', 'Has one of these tags'), text('notTagged', 'Has none of these tags')),
      ]));
  }

  function drawLookups() {
    const lookups = (playbook.lookups ||= []);
    const help = `You can use these names, filled in from the incident: ${L.catalog.queryVariables.map(v => v.name).join(', ')}.`;
    $('lookups').replaceChildren(...lookups.map((l, i) => el('div', { className: 'lookup' },
      head(`Lookup ${i + 1}`, lookups, i, 'l'),
      field('Name', input(`l${i}-name`, l.name, v => { l.name = v.trim(); }, { maxLength: 30, placeholder: 'failedSignIns', spellcheck: false }), `Steps can check lookup.${l.name || 'name'}.rows, or a column: lookup.${l.name || 'name'}.ColumnName`),
      choices(`l${i}-source`, 'Where', [{ value: 'sentinel', text: 'Sentinel' }, { value: 'defender', text: 'Defender (Advanced Hunting)' }], v => l.source === v, v => { l.source = v; }, { type: 'radio' }),
      field('Query', input(`l${i}-query`, Array.isArray(l.query) ? l.query.join('\n') : l.query, v => { l.query = v.includes('\n') ? v.split('\n') : v; }, { rows: 5, className: 'code', spellcheck: false }), help),
      field('Hours to look back', input(`l${i}-hours`, l.lookbackHours ?? 24, v => { if (v.trim() === '') delete l.lookbackHours; else l.lookbackHours = Number(v); }, { type: 'number', min: 1, max: 720 })),
      errors(`lookup-${i}`))));
  }

  function head(title, list, i, prefix) {
    const move = (by, dir) => () => {
      const target = i + by;
      [list[i], list[target]] = [list[target], list[i]];
      redraw();
      const next = document.querySelector(`[data-key="${CSS.escape(`${prefix}${target}-${dir}`)}"]`);
      const fallback = document.querySelector(`[data-key="${CSS.escape(`${prefix}${target}-${dir === 'up' ? 'down' : 'up'}`)}"]`);
      (next && !next.disabled ? next : fallback)?.focus();
    };
    return el('div', { className: 'step-head' }, el('strong', { textContent: title }), el('div', { className: 'row' },
      list.length > 1 && el('button', { type: 'button', className: 'small', 'data-key': `${prefix}${i}-up`, textContent: 'Up', disabled: i === 0, onclick: move(-1, 'up'), 'aria-label': `Move ${title} up` }),
      list.length > 1 && el('button', { type: 'button', className: 'small', 'data-key': `${prefix}${i}-down`, textContent: 'Down', disabled: i === list.length - 1, onclick: move(1, 'down'), 'aria-label': `Move ${title} down` }),
      el('button', { type: 'button', className: 'small', textContent: 'Remove', onclick: () => { list.splice(i, 1); redraw(); }, 'aria-label': `Remove ${title}` })));
  }

  // Not a live region: these redraw on every keystroke, and a screen reader would read them out each time.
  const errors = where => el('div', { 'data-errors': where });

  const ACTION_GROUPS = [['Users', 'User'], ['Devices', 'Device'], ['Email', 'Email'], ['Indicators', 'Indicator'], ['The incident', 'Incident']];
  const actionOptions = [{ value: '', text: 'Choose…' }, ...ACTION_GROUPS.map(([group, scope]) => ({
    group, options: L.catalog.actions.filter(a => a.targets[0].scope === scope).map(a => ({ value: a.name, text: a.title, title: a.description })),
  }))];

  const factOptions = () => {
    const by = scope => L.catalog.facts.filter(f => f.scope === scope).map(f => ({ value: f.name, text: f.name, title: f.description }));
    const used = playbook.steps.flatMap(s => L.readWhen(s.when)?.items || []).map(c => c.fact).filter(f => /^lookup\./.test(f || ''));
    const lookups = [...new Set([...(playbook.lookups || []).filter(l => l.name).map(l => `lookup.${l.name}.rows`), ...used])];
    return [{ value: '', text: 'Choose…' },
      ...(lookups.length ? [{ group: 'Lookups', options: asOptions(lookups) }] : []),
      ...[['Users', 'User'], ['Devices', 'Device'], ['Indicators', 'Indicator'], ['Email', 'Email'], ['The incident', 'Incident']].map(([group, scope]) => ({ group, options: by(scope) }))];
  };

  function drawSteps() {
    $('steps').replaceChildren(...playbook.steps.map((s, i) => {
      const action = L.actions.get(s.do);
      const key = name => `s${i}-${name}`;
      return el('li', { className: 'step' }, head(`Step ${i + 1}`, playbook.steps, i, 's'),
        field('Do this', select(key('do'), s.do, action || !s.do ? actionOptions : [...actionOptions, { value: s.do, text: s.do }], v => {
          L.changeAction(s, v);
        }), action?.description),
        ...(action ? stepDetails(s, action, key) : []),
        errors(`step-${i}`));
    }));
  }

  function stepDetails(s, action, key) {
    return [
      action.targets.length > 1 && choices(key('to'), 'To', action.targets.map(t => ({ value: t.name, text: t.phrase })), v => (s.to || action.targets[0].name) === v, v => { s.to = v; }, { type: 'radio' }),
      ...action.parameters.map(p => parameter(s, p, key(p.name))),
      conditions(s, key),
      !action.notifyOnly && choices(key('approval'), 'Does someone approve it first?', [
        { value: 'automatic', text: 'No, just do it', disabled: !action.canBeAutomatic, title: action.canBeAutomatic ? '' : 'This is disruptive, so it always needs approval.' },
        { value: 'required', text: 'Yes, ask in Teams' },
      ], v => (L.isAutomatic(s) ? 'automatic' : 'required') === v, v => { if (v === 'required' || action.canBeAutomatic) s.approval = v; }, { type: 'radio', hint: action.canBeAutomatic ? '' : 'This is disruptive, so it always needs approval.' }),
      !action.notifyOnly && field('Reason', input(key('because'), s.because, v => { s.because = v; }, { maxLength: 500 }), 'Whoever approves it reads this. {{user.name}}, {{device.name}} and other facts are filled in.'),
    ];
  }

  function parameter(s, p, key) {
    const set = v => { s.with = { ...s.with, [p.name]: v }; if (v === undefined || v === '') delete s.with[p.name]; };
    const value = s.with?.[p.name];
    const title = L.label(p.name);
    if (p.kind === 'YesNo') return choices(key, '', [{ value: 'yes', text: p.description }], () => value === true, (_, on) => set(on || undefined), { srLegend: title });
    if (p.kind === 'Choice') return choices(key, title, asOptions(p.choices), v => value === v, v => set(v), { type: 'radio', hint: p.description });
    if (p.kind === 'List') return field(title, input(key, L.showValue(value), v => set(words(v))), `${p.description} Separate with commas.`);
    return field(title, input(key, value, v => set(v), p.template ? { rows: 2 } : {}), p.description + (p.template ? ' Facts like {{user.name}} are filled in.' : ''));
  }

  function conditions(s, key) {
    const when = L.readWhen(s.when);
    if (!when) {
      return el('div', { className: 'field' }, el('span', { className: 'label', textContent: 'Only if' }),
        el('p', { className: 'hint', textContent: 'These conditions have groups inside groups, which this page can\'t edit. They\'re kept as they are.' }), el('pre', { textContent: JSON.stringify(s.when, null, 2) }));
    }
    const save = () => { s.when = L.writeWhen(when); };
    const rows = when.items.map((c, n) => {
      const op = L.operatorOf(c);
      const info = L.factInfo(c.fact);
      const replace = next => { when.items[n] = next; save(); };
      const change = text => replace({ fact: c.fact, [op]: L.parseValue(c.fact, op, text) });
      const fixed = info?.kind === 'YesNo' ? ['true', 'false'] : info?.levels?.length && (op === 'atLeast' || op === 'atMost') ? info.levels : null;
      const value = !op ? el('span') : fixed
        ? select(key(`v${n}`), String(c[op]).toLowerCase() === 'true' ? 'true' : fixed.find(f => f.toLowerCase() === String(c[op]).toLowerCase()) || '', [{ value: '', text: 'Choose…' }, ...fixed.map(f => ({ value: f, text: f === 'true' ? 'yes' : f === 'false' ? 'no' : f }))], change)
        : input(key(`v${n}`), L.showValue(c[op]), change, { placeholder: info?.levels?.length ? info.levels.join(', ') : info?.example || '' });
      value.setAttribute('aria-label', 'Value');
      const baseFactOptions = factOptions();
      const factList = !c.fact || L.factInfo(c.fact) ? baseFactOptions : [...baseFactOptions, { value: c.fact, text: c.fact }];
      const factBox = select(key(`f${n}`), c.fact, factList, v => {
        const first = L.operatorsFor(v)[0];
        replace(v ? { fact: v, [first]: L.factInfo(v).kind === 'YesNo' ? true : '' } : { fact: '' });
      });
      factBox.setAttribute('aria-label', 'What to check');
      factBox.title = info?.description || '';
      const opBox = select(key(`o${n}`), op, L.operatorsFor(c.fact).map(o => ({ value: o, text: L.OPERATORS[o] })), v => {
        const nextVal = (v === 'atLeast' || v === 'atMost') && Array.isArray(c[op]) ? (c[op][0] ?? '') : c[op];
        replace({ fact: c.fact, [v]: nextVal });
      });
      opBox.setAttribute('aria-label', 'Comparison');
      return el('div', { className: 'condition' }, factBox, opBox, value,
        el('button', { type: 'button', className: 'small', textContent: 'Remove', 'aria-label': `Remove condition ${n + 1}`, onclick: () => { when.items.splice(n, 1); save(); redraw(); } }));
    });
    const column = when.items.some(c => /^lookup\./.test(c.fact || ''));
    return el('div', { className: 'field' }, el('span', { className: 'label', textContent: 'Only if' }),
      rows.length === 0 && el('p', { className: 'hint', textContent: 'No conditions, so it always does this.' }),
      rows.length > 1 && choices(key('mode'), '', [{ value: 'all', text: 'All of these' }, { value: 'any', text: 'Any of these' }], v => when.mode === v, v => { when.mode = v; save(); }, { type: 'radio', srLegend: 'Condition match mode' }),
      ...rows,
      column && el('p', { className: 'hint', textContent: 'To check a column instead of the number of rows, edit the file and use lookup.name.ColumnName.' }),
      el('button', { type: 'button', className: 'small', textContent: 'Add a condition', onclick: () => { const idx = when.items.length; when.items.push({ fact: '' }); save(); redraw(); document.querySelector(`[data-key="${CSS.escape(key(`f${idx}`))}"]`)?.focus(); } }),
      rows.length > 0 && !L.actions.get(s.do).notifyOnly && choices(key('unknown'), 'If that can\'t be checked', [{ value: 'skip', text: 'Skip this step' }, { value: 'ask', text: 'Ask someone' }], v => (s.ifUnknown || 'skip') === v, v => { s.ifUnknown = v; }, { type: 'radio' }));
  }

  function drawLimits() {
    const limits = (playbook.limits ||= {});
    const number = (key, label, hint, min, max, placeholder) => field(label, input(`limit-${key}`, limits[key], v => { if (v.trim() === '') delete limits[key]; else limits[key] = Number(v); }, { type: 'number', min, max, placeholder }), hint);
    $('limits').replaceChildren(
      number('maxRunsPerHour', 'Runs in an hour before everything needs approval', 'A safety net, in case it matches far more than you meant.', 1, 500, '25'),
      number('approvalMinutes', 'Minutes to approve', 'Leave empty to use the client\'s setting.', 5, 1440, 'the client\'s setting'),
      errors('limits'));
  }

  // ----- The right-hand side -----

  function addUniqueTest(test) {
    const names = new Set((playbook.tests || []).map(t => t.name));
    for (let n = 2, name = test.name; names.has(test.name); n++) test.name = `${name} ${n}`;
    playbook.tests = [...(playbook.tests || []), test];
  }

  function drawSimulatorControls() {
    if (!simTouched) simScenario = L.defaultScenario(playbook);
    const s = simScenario;
    const facts = L.referencedFacts(playbook);
    const setAlert = v => { simTouched = true; s.alertName = v; drawSimulatorResult(); };
    const setSeverity = v => { simTouched = true; s.severity = v; drawSimulatorResult(); };
    const setEntity = (name, on) => { simTouched = true; s.entities = toggle(s.entities, name, on); drawSimulatorResult(); };
    const setTags = v => { simTouched = true; s.tags = words(v); drawSimulatorResult(); };
    const showTags = !!(playbook.trigger?.tagged?.length || playbook.trigger?.notTagged?.length || s.tags?.length);

    const factRows = facts.map(name => {
      const info = L.factInfo(name);
      const val = s.given[name];
      const setFact = next => {
        simTouched = true;
        if (next === undefined) delete s.given[name];
        else s.given[name] = next;
        drawSimulatorResult();
      };
      let control;
      if (info?.kind === 'YesNo') {
        const cur = val === true ? 'true' : val === false ? 'false' : val === null ? 'null' : '';
        control = el('select', {
          'aria-label': `Simulated value for ${name}`,
          onchange: e => setFact(e.target.value === '' ? undefined : e.target.value === 'null' ? null : e.target.value === 'true'),
        }, [
          el('option', { value: '', textContent: 'Unknown (not set)' }),
          el('option', { value: 'true', textContent: 'yes (true)' }),
          el('option', { value: 'false', textContent: 'no (false)' }),
          el('option', { value: 'null', textContent: 'Check failed (null)' }),
        ]);
        control.value = cur;
      } else if (info?.levels?.length) {
        const cur = val === null ? 'null' : (typeof val === 'string' ? (info.levels.find(lv => lv.toLowerCase() === val.toLowerCase()) || '') : '');
        control = el('select', {
          'aria-label': `Simulated value for ${name}`,
          onchange: e => setFact(e.target.value === '' ? undefined : e.target.value === 'null' ? null : e.target.value),
        }, [
          el('option', { value: '', textContent: 'Unknown (not set)' }),
          ...info.levels.map(lv => el('option', { value: lv, textContent: lv })),
          el('option', { value: 'null', textContent: 'Check failed (null)' }),
        ]);
        control.value = cur;
      } else {
        control = el('input', {
          value: val === null ? 'null' : L.showValue(val),
          placeholder: info?.example ? `e.g. ${info.example} (blank = unknown)` : 'blank = unknown',
          'aria-label': `Simulated value for ${name}`,
          oninput: e => {
            const raw = e.target.value.trim();
            if (raw === '') setFact(undefined);
            else if (raw.toLowerCase() === 'null') setFact(null);
            else setFact(L.parseValue(name, info?.kind === 'List' ? 'contains' : 'is', raw));
          },
        });
      }
      return el('div', { className: 'sim-fact-row' },
        el('label', { textContent: name, title: info?.description || '' }),
        control);
    });

    const entityPills = el('fieldset', { className: 'field' },
      el('legend', { className: 'label', textContent: 'Entities on the incident' }),
      el('div', { className: 'choices' }, L.catalog.entities.map(ent => el('label', {},
        el('input', { type: 'checkbox', checked: (s.entities || []).includes(ent), onchange: e => setEntity(ent, e.target.checked) }), ent))));

    const sevSelect = el('select', { 'aria-label': 'Simulated incident severity', onchange: e => setSeverity(e.target.value) },
      L.catalog.severities.map(v => el('option', { value: v, textContent: v })));
    sevSelect.value = s.severity || 'Medium';

    $('sim-controls').replaceChildren(
      field('Alert name', el('input', { value: s.alertName || '', placeholder: 'e.g. Possible ransomware', oninput: e => setAlert(e.target.value) })),
      field('Severity', sevSelect),
      entityPills,
      showTags && field('Tags', el('input', { value: (s.tags || []).join(', '), placeholder: 'Separate with commas', oninput: e => setTags(e.target.value) })),
      facts.length > 0 && el('div', { className: 'field' },
        el('span', { className: 'label', textContent: 'Simulated facts' }),
        el('div', { className: 'sim-facts' }, ...factRows)));
  }

  function drawSimulatorResult() {
    const problems = L.problems(playbook);
    const sim = L.simulate(playbook, simScenario);
    const canSave = problems.length === 0 && !!String(simScenario.alertName || '').trim() && !(simScenario.entities || []).includes('app');
    $('sim-save').disabled = !canSave;

    if (!sim.matched) {
      $('sim-result').replaceChildren(
        el('p', { className: 'sim-verdict miss', textContent: "Trigger doesn't match — playbook wouldn't run." }),
        el('ul', { className: 'sim-list' }, ...sim.triggerReasons.map(r => el('li', { textContent: r }))));
      return;
    }

    const badgeText = { automatic: 'Auto', approval: 'Ask', skipped: 'Skip' };
    const badgeClass = { automatic: 'auto', approval: 'ask', skipped: 'skip' };
    $('sim-result').replaceChildren(
      el('p', { className: 'sim-verdict ok', textContent: 'Trigger matches — playbook would run:' }),
      sim.steps.length === 0
        ? el('p', { className: 'hint', textContent: 'Add a step to see what happens.' })
        : el('ul', { className: 'sim-list' }, ...sim.steps.map(st => {
          const headline = st.outcome === 'skipped'
            ? `${st.title}`
            : `${st.title} (${st.target})`;
          const sub = [st.detail, st.reason, st.note ? `Note: ${st.note}` : ''].filter(Boolean).join(' — ');
          return el('li', {},
            el('span', { className: `sim-badge ${badgeClass[st.outcome]}`, textContent: badgeText[st.outcome] }),
            el('strong', { textContent: headline }),
            sub && el('p', { className: 'sim-detail', textContent: sub }));
        })));
  }

  function drawSummary() {
    const p = L.clean(playbook);
    const triggers = L.explainTrigger(p.trigger);
    $('explain').replaceChildren(
      el('p', { textContent: p.trigger.everyIncident ? 'Runs for every incident, and again when an alert is added.' : 'Runs for an incident when:' }),
      p.trigger.everyIncident ? '' : el('ul', {}, (triggers.length ? triggers : ['nothing chosen yet']).map(t => el('li', { textContent: t }))),
      el('p', { textContent: 'Then:' }), el('ol', {}, p.steps.map(s => el('li', { textContent: L.explainStep(s) }))));

    const problems = L.problems(playbook);
    $('problems-card').className = problems.length ? 'card' : 'card ok';
    $('problems-card').querySelector('h2').textContent = problems.length ? 'To fix' : 'Nothing to fix';
    $('problems').replaceChildren(...problems.map(x => el('li', { textContent: x.message })));
    for (const box of document.querySelectorAll('[data-errors]')) {
      box.replaceChildren(...problems.filter(x => x.where === box.dataset.errors).map(x => el('p', { className: 'invalid', textContent: x.message })));
    }

    drawSimulatorResult();

    const tests = playbook.tests?.length || 0;
    $('test-status').textContent = tests ? `It has ${tests} test${tests > 1 ? 's' : ''}. They run on every change, and say so if this playbook starts behaving differently. This page only checks that they still match your steps and lookups. If you wrote or edited one by hand, the pull request check finds the rest.`
      : 'A test is an example incident and what should happen. It needs one before it can run in Enforce.';
    $('write-test').disabled = problems.length > 0;
    $('write-test').textContent = tests ? 'Add another' : 'Write a test for me';
    $('remove-tests').hidden = !tests;
    for (const id of ['github', 'copy', 'download']) $(id).disabled = problems.length > 0;
    $('json').textContent = L.toJson(playbook);
    try { localStorage.setItem(SAVE, JSON.stringify({ playbook, idTouched, repo: $('repo').value })); } catch { /* Private window: nothing is kept. */ }
  }

  /** After typing: only the summary changes, so the box being typed in is left alone. */
  function changed(target) {
    if (target.dataset.key === 'name' && !idTouched) document.querySelector('[data-key=id]').value = playbook.id;
    drawSummary();
  }

  function redraw() {
    const key = document.activeElement?.dataset?.key;
    drawAbout(); drawTrigger(); drawLookups(); drawSteps(); drawLimits(); drawSimulatorControls(); drawSummary();
    if (key) document.querySelector(`[data-key="${CSS.escape(key)}"]`)?.focus();
  }

  function populateRecipes() {
    const groups = [...new Set(L.RECIPES.map(r => r.category))];
    $('recipe').replaceChildren(
      el('option', { value: '', textContent: 'Start from a recipe…' }),
      ...groups.map(cat => el('optgroup', { label: cat },
        L.RECIPES.filter(r => r.category === cat).map(r => el('option', { value: r.id, textContent: r.title, title: r.summary })))));
    $('recipe').value = '';
  }

  // ----- Buttons -----

  const say = message => { $('send-status').textContent = message; };
  const showOpenError = message => {
    const banner = $('open-error');
    banner.textContent = message || '';
    banner.hidden = !message;
  };

  $('recipe').addEventListener('change', e => {
    const id = e.target.value;
    e.target.value = '';
    const recipe = L.RECIPES.find(r => r.id === id);
    if (!recipe) return;
    if ((playbook.name || playbook.steps.length || playbook.lookups?.length)
      && !confirm(`Load the "${recipe.title}" recipe? What you have here will be replaced.`)) return;
    showOpenError('');
    playbook = JSON.parse(JSON.stringify(recipe.playbook));
    idTouched = false;
    simTouched = false;
    simScenario = L.defaultScenario(playbook);
    redraw();
    say(`Loaded recipe: ${recipe.title}. Edit it to suit your alerts.`);
  });
  $('sim-match').addEventListener('click', () => {
    simTouched = false;
    simScenario = L.defaultScenario(playbook);
    drawSimulatorControls();
    drawSimulatorResult();
  });
  $('sim-clear-facts').addEventListener('click', () => {
    simTouched = true;
    simScenario.given = {};
    drawSimulatorControls();
    drawSimulatorResult();
  });
  $('sim-save').addEventListener('click', () => {
    const test = L.testFromSimulation(playbook, simScenario);
    if (!test) { $('test-status').textContent = "Couldn't turn this simulated incident into a test. Check that an alert name is filled in."; return; }
    addUniqueTest(test);
    drawSummary();
    say(`Saved "${test.name}" to this playbook's tests.`);
  });
  $('add-step').addEventListener('click', () => { playbook.steps.push({ do: '' }); redraw(); $('steps').lastElementChild?.querySelector('select')?.focus(); });
  $('add-lookup').addEventListener('click', () => { (playbook.lookups ||= []).push({ name: '', source: 'sentinel', query: '', lookbackHours: 24 }); redraw(); $('lookups').lastElementChild?.querySelector('input')?.focus(); });
  $('write-test').addEventListener('click', () => {
    const test = L.writeTest(playbook);
    if (!test) { $('test-status').textContent = 'These conditions are too involved to write a test for. Add one by hand (docs/playbooks.md).'; return; }
    addUniqueTest(test);
    drawSummary();
  });
  $('remove-tests').addEventListener('click', () => {
    if (!confirm('Remove every test from this playbook? You can write new ones here.')) return;
    delete playbook.tests;
    drawSummary();
    // The button that was pressed is gone, and the other one is off while something needs fixing.
    ($('write-test').disabled ? $('add-step') : $('write-test')).focus();
  });
  $('repo').addEventListener('input', () => {
    if (/^[\w.-]+\/[\w.-]+$/.test($('repo').value.trim()) || !$('repo').value.trim()) $('repo').removeAttribute('aria-invalid');
    drawSummary();
  });
  $('github').addEventListener('click', () => {
    if (!/^[\w.-]+\/[\w.-]+$/.test($('repo').value.trim())) { $('repo').setAttribute('aria-invalid', 'true'); say('Fill in the repository first, as owner/repository.'); $('repo').focus(); return; }
    $('repo').removeAttribute('aria-invalid');
    const url = L.newFileUrl($('repo').value.trim(), playbook);
    if (!url) { say('This playbook is too long for a link. Use Copy, then on GitHub: playbooks > Add file > Create new file, and paste.'); return; }
    window.open(url, '_blank', 'noopener,noreferrer');
    say('On GitHub, choose "Create a new branch and start a pull request". To change a playbook that already exists, open its file there and paste a copy instead.');
  });
  $('copy').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(L.toJson(playbook)); say('Copied.'); }
    catch { say('Your browser blocked copying. Open "The file" below, select the text and copy it.'); }
  });
  $('download').addEventListener('click', () => {
    const id = L.clean(playbook).id || 'playbook';
    const url = URL.createObjectURL(new Blob([L.toJson(playbook)], { type: 'application/json' }));
    el('a', { href: url, download: `${id}.json` }).click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    say(`Downloaded ${id}.json. Put it in the playbooks folder.`);
  });
  $('reset').addEventListener('click', () => {
    if ((playbook.name || playbook.steps.length || playbook.lookups?.length) && !confirm('Start again? What you have here will be cleared.')) return;
    showOpenError('');
    playbook = L.blank(); idTouched = false; simTouched = false; simScenario = L.defaultScenario(playbook); redraw();
  });
  $('open').addEventListener('click', () => $('file').click());
  $('file').addEventListener('change', async e => {
    const [file] = e.target.files;
    e.target.value = '';
    if (!file) return;
    try {
      if (file.size > MAX_OPEN_BYTES) throw new Error('file is too large (max 1 MB)');
      const opened = validateOpened(JSON.parse(await file.text()));
      showOpenError('');
      playbook = opened; idTouched = true; simTouched = false; simScenario = L.defaultScenario(playbook); redraw(); say(`Opened ${file.name}.`);
    } catch (error) { showOpenError(`${file.name} isn't a playbook: ${error.message}`); }
  });
  $('form').addEventListener('submit', e => e.preventDefault());

  populateRecipes();
  try {
    const saved = JSON.parse(localStorage.getItem(SAVE) || 'null');
    if (saved?.playbook) { playbook = validateOpened(saved.playbook); idTouched = !!saved.idTouched; }
    $('repo').value = typeof saved?.repo === 'string' ? saved.repo : '';
  } catch { /* Nothing usable saved: start blank. */ }
  simScenario = L.defaultScenario(playbook);
  redraw();
})();
