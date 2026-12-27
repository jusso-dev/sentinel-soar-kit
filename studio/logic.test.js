// node --test studio/logic.test.js
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

require('./catalog.js');
const logic = require('./logic.js')(globalThis.SOAR_CATALOG);
const root = path.join(__dirname, '..');
const library = fs.readdirSync(path.join(root, 'playbooks')).filter(f => f.endsWith('.json') && f !== 'catalog.json')
  .map(f => [f, JSON.parse(fs.readFileSync(path.join(root, 'playbooks', f), 'utf8'))]);

test('opening and saving a playbook never changes what it says', () => {
  for (const [file, playbook] of library) assert.deepEqual(JSON.parse(logic.toJson(playbook)), playbook, file);
});

test('something the page does not know is kept, not dropped', () => {
  const odd = { ...library[0][1], fromTheFuture: { a: [1] }, steps: [{ do: 'new-action', extra: true }] };
  const saved = JSON.parse(logic.toJson(odd));
  assert.deepEqual(saved.fromTheFuture, { a: [1] });
  assert.deepEqual(saved.steps, [{ do: 'new-action', extra: true }]);
  // Cleared optional fields (undefined values) are omitted instead of emitting invalid JSON.
  const withCleared = { ...library[0][1], lookups: [{ name: 'q', source: 'sentinel', query: 'SigninLogs', lookbackHours: undefined }], limits: { maxRunsPerHour: undefined } };
  const cleaned = JSON.parse(logic.toJson(withCleared));
  assert.equal(cleaned.limits, undefined);
  assert.equal('lookbackHours' in cleaned.lookups[0], false);
});

test('the library has no problems, and every step can be explained', () => {
  for (const [file, playbook] of library) {
    assert.deepEqual(logic.problems(playbook), [], file);
    for (const step of playbook.steps) assert.doesNotMatch(logic.explainStep(step), /undefined| \? |Unknown action/, `${file}: ${logic.explainStep(step)}`);
    assert.ok(logic.explainTrigger(playbook.trigger).length > 0, file);
  }
});

test('says what is wrong while typing', () => {
  const messages = p => logic.problems({ ...logic.blank(), name: 'A', id: 'a-a', description: 'd', owner: 'o', trigger: { everyIncident: true }, ...p }).map(x => x.message).join(' | ');
  assert.match(messages({ steps: [] }), /at least one step/);
  assert.match(messages({ trigger: {}, steps: [{ do: 'revoke-sessions' }] }), /which incidents/);
  assert.match(messages({ trigger: { notTagged: ['x'] }, steps: [{ do: 'revoke-sessions' }] }), /which incidents/);
  assert.match(messages({ trigger: { titleContains: ['travel'] }, steps: [{ do: 'revoke-sessions' }] }), /alertNameContains/);
  assert.match(messages({ trigger: { everyIncident: true, severity: ['High'] }, steps: [{ do: 'revoke-sessions' }] }), /never matter/);
  assert.match(messages({ steps: [{ do: 'isolate-device', approval: 'automatic' }] }), /always needs approval/);
  assert.match(messages({ steps: [{ do: 'notify-teams' }] }), /fill in "Message"/);
  assert.match(messages({ steps: [{ do: 'notify-teams', with: { message: 'Hi {{user.nam}}' } }] }), /no fact called "user.nam"/);
  assert.match(messages({ steps: [{ do: 'revoke-sessions', when: { fact: 'user.riskLevel', is: 'severe' } }] }), /none, low, medium or high/);
  assert.match(messages({ steps: [{ do: 'revoke-sessions', when: { fact: 'user.riskLevel' } }] }), /Say what user.riskLevel should be/);
  assert.match(messages({ steps: [{ do: 'revoke-sessions', when: { not: { fact: 'lookup.x.rows', atLeast: 1 } } }] }), /no lookup called "x"/);
  assert.match(messages({ steps: [{ do: 'tag-incident', with: { tags: ['SOAR-x'] } }] }), /can't start with soar-/);
  assert.match(messages({ lookups: [{ name: 'q', source: 'sentinel', query: 'SigninLogs | evaluate hint.distribution = per_node python("x")' }], steps: [{ do: 'revoke-sessions' }] }), /python plugin/);
  assert.match(messages({ lookups: [{ name: 'q', source: 'sentinel', query: '// note\n.drop table X' }], steps: [{ do: 'revoke-sessions' }] }), /management command/);
  assert.match(messages({ lookups: [{ name: 'q', source: 'sentinel', query: 'SigninLogs | take 9999; print 1' }], steps: [{ do: 'revoke-sessions' }] }), /Only let statements/);
  assert.match(messages({ lookups: [{ name: 'q', source: 'sentinel', query: 'let accounts = dynamic([]); SigninLogs' }], steps: [{ do: 'revoke-sessions' }] }), /can't define it with let/);
  assert.match(messages({ lookups: [{ name: 'q', source: 'sentinel', query: 'SigninLogs', lookbackHours: 0 }], steps: [{ do: 'revoke-sessions' }] }), /lookbackHours must be/);
  assert.match(messages({ lookups: [{ name: 'q', source: 'sentinel', query: 'SigninLogs', lookbackHours: 721 }], steps: [{ do: 'revoke-sessions' }] }), /lookbackHours must be/);
  assert.match(messages({ limits: { maxRunsPerHour: 0 }, steps: [{ do: 'revoke-sessions' }] }), /maxRunsPerHour must be/);
  assert.match(messages({ limits: { approvalMinutes: 2 }, steps: [{ do: 'revoke-sessions' }] }), /approvalMinutes must be/);
  assert.equal(messages({ steps: [{ do: 'revoke-sessions' }] }), '');
});

test('conditions survive the trip through the form', () => {
  const a = { fact: 'user.riskLevel', is: 'high' };
  const b = { fact: 'signIns.count', atLeast: 3 };
  for (const when of [undefined, a, [a, b], { anyOf: [a, b] }]) assert.deepEqual(logic.writeWhen(logic.readWhen(when)), when);
  // Nested groups are left alone rather than shown wrongly.
  assert.equal(logic.readWhen([a, { not: b }]), null);
  assert.equal(logic.readWhen({ anyOf: [a, { allOf: [a, b] }] }), null);
});

test('typed values become the type the fact needs', () => {
  assert.equal(logic.parseValue('user.enabled', 'is', 'false'), false);
  assert.equal(logic.parseValue('signIns.count', 'atLeast', '10'), 10);
  assert.deepEqual(logic.parseValue('user.riskLevel', 'is', 'high, medium'), ['high', 'medium']);
  assert.deepEqual(logic.parseValue('user.jobTitle', 'contains', 'Chief'), 'Chief');
  assert.equal(logic.parseValue('lookup.x.Prompts', 'atLeast', '5'), 5);
  assert.equal(logic.parseValue('signIns.count', 'atLeast', 'lots'), 'lots');
});

test('makes a usable id from any name', () => {
  assert.equal(logic.slug('Impossible travel!'), 'impossible-travel');
  assert.equal(logic.slug('  3rd party (Übung) -- '), 'rd-party-ubung');
  assert.equal(logic.slug('x'.repeat(80)).length, 50);
});

test('the GitHub link carries the file, and is not offered when it is too long', () => {
  const url = new URL(logic.newFileUrl('acme/soar', library.find(([f]) => f === 'leaked-credentials.json')[1]));
  assert.equal(url.pathname, '/acme/soar/new/main/playbooks');
  assert.equal(url.searchParams.get('filename'), 'leaked-credentials.json');
  assert.equal(JSON.parse(url.searchParams.get('value')).id, 'leaked-credentials');
  assert.equal(logic.newFileUrl('not a repo', library[0][1]), null);
  assert.equal(logic.newFileUrl('acme/soar', { ...library[0][1], description: 'x'.repeat(9000) }), null);
});

// The page's own idea of what will happen, checked against the real engine.
test('the tests it writes pass in the real engine', { skip: !fs.existsSync(path.join(root, 'tools/soar/bin/Release/net10.0/soar.dll')) && 'build tools/soar in Release first' }, () => {
  const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'studio-'));
  try {
    fs.mkdirSync(path.join(dir, 'playbooks'));
    let written = 0;
    const save = p => {
      const written1 = logic.writeTest(p);
      if (!written1) return;
      written++;
      fs.writeFileSync(path.join(dir, 'playbooks', `${p.id}.json`), logic.toJson({ ...p, tests: [written1] }));
    };
    library.forEach(([, p]) => save(p));
    // Every action by itself, and every fact in a condition.
    for (const action of globalThis.SOAR_CATALOG.actions) {
      const values = { message: 'm', title: 't', tags: ['x'], owner: 'a@contoso.com', severity: 'High', classification: 'BenignPositive', comment: 'c' };
      const need = Object.fromEntries(action.parameters.filter(x => x.required).map(x => [x.name, values[x.name]]));
      save({ ...logic.blank(), id: `action-${action.name}`, name: action.name, description: 'd', owner: 'o', trigger: { everyIncident: true }, steps: [{ do: action.name, with: need }] });
    }
    for (const fact of globalThis.SOAR_CATALOG.facts) {
      const op = logic.operatorsFor(fact.name)[0];
      save({ ...logic.blank(), id: `fact-${fact.name.toLowerCase().replace('.', '-')}`, name: fact.name, description: 'd', owner: 'o', trigger: { everyIncident: true },
        steps: [{ do: 'tag-incident', when: { fact: fact.name, [op]: logic.parseValue(fact.name, op, fact.example) }, with: { tags: ['x'] } }] });
    }
    assert.ok(written > 60, `only ${written}`);
    try {
      execFileSync(process.env.DOTNET_ROOT ? path.join(process.env.DOTNET_ROOT, 'dotnet') : 'dotnet', [path.join(root, 'tools/soar/bin/Release/net10.0/soar.dll'), 'check', '--root', dir], { encoding: 'utf8' });
    } catch (e) {
      assert.fail(e.stdout.split('\n').filter(l => !l.startsWith('ok')).join('\n'));
    }
  } finally {
    fs.rmSync(dir, { recursive: true });
  }
});
