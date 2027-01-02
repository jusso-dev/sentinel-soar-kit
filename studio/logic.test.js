// node --test studio/logic.test.js
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync, spawnSync } = require('node:child_process');

require('./catalog.js');
const logic = require('./logic.js')(globalThis.SOAR_CATALOG);
const root = path.join(__dirname, '..');
const soarDll = path.join(root, 'tools/soar/bin/Release/net10.0/soar.dll');
const dotnet = process.env.DOTNET_ROOT ? path.join(process.env.DOTNET_ROOT, 'dotnet') : 'dotnet';
const noEngine = !fs.existsSync(soarDll) && 'build tools/soar in Release first';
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
  const rows = n => messages({ lookups: [{ name: 'q', source: 'sentinel', query: 'SigninLogs' }], steps: [{ do: 'revoke-sessions', when: { fact: 'lookup.q.rows', atMost: n } }] });
  assert.match(rows(1001), /only counted up to 1000/);
  assert.doesNotMatch(rows(1000), /only counted/);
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

const basePlaybook = (overrides = {}) => ({
  ...logic.blank(),
  name: 'Test playbook',
  id: 'test-playbook',
  description: 'A test playbook.',
  owner: 'SOC team',
  trigger: { everyIncident: true },
  steps: [{ do: 'revoke-sessions' }],
  ...overrides,
});

const problemText = overrides => logic.problems(basePlaybook(overrides)).map(x => x.message).join(' | ');

test('validates metadata length limits and reserved IDs matching C# PlaybookReader', () => {
  assert.match(problemText({ name: 'a'.repeat(101) }), /most is 100/);
  assert.match(problemText({ id: 'a'.repeat(51) }), /most is 50/);
  assert.match(problemText({ description: 'a'.repeat(1001) }), /most is 1000/);
  assert.match(problemText({ owner: 'a'.repeat(201) }), /most is 200/);
  for (const reserved of ['respond-user', 'respond-custom', 'notify', 'rollback', 'catalog']) {
    assert.match(problemText({ id: reserved }), /kit uses itself/, reserved);
  }
  assert.match(problemText({ name: '', id: 'BadId' }), /lower-case words/);
});

test('validates trigger severities, tactics, entities, alertNameContains length, and unknown keys', () => {
  assert.match(problemText({ trigger: { alertNameContains: ['ab'] } }), /at least 3 characters/);
  assert.match(problemText({ trigger: { severity: ['Critical'] } }), /severity is/);
  assert.match(problemText({ trigger: { tactics: ['NotATactic'] } }), /MITRE tactic/);
  assert.match(problemText({ trigger: { mustHave: ['user'] } }), /mustHave "user"/);
  assert.match(problemText({ trigger: { unknownField: ['x'] } }), /isn't a trigger setting/);
  assert.equal(problemText({ trigger: { everyIncident: true, notTagged: ['ignore'] } }), '');
  assert.equal(problemText({ trigger: { severity: ['high'], tactics: ['credentialaccess'], mustHave: ['account'] } }), '');
});

test('validates KQL lookup rules and limits with C# LookupQuery.Check parity', () => {
  const withQuery = query => problemText({ lookups: [{ name: 'q', source: 'sentinel', query }] });
  assert.match(withQuery(''), /needs a query/);
  assert.match(withQuery('// comment only'), /nothing to run/);
  assert.match(withQuery('a'.repeat(8001)), /most is 8000/);
  assert.match(withQuery('SigninLogs | take 5;'), /Remove the semicolon/);
  assert.match(withQuery('let x = 1; .show tables'), /management command/);
  assert.match(withQuery('set notruncation; SigninLogs'), /set, alias, declare, or restrict/);
  assert.match(withQuery('alias database X = cluster("y").database("z"); SigninLogs'), /set, alias, declare, or restrict/);
  assert.match(withQuery('declare query_parameters(x:string); SigninLogs'), /set, alias, declare, or restrict/);
  assert.match(withQuery('restrict access to (SigninLogs); SigninLogs'), /set, alias, declare, or restrict/);
  assert.match(withQuery('externaldata(x:string)["https://evil.example"]'), /externaldata/);
  assert.match(withQuery('cluster("other").database("db").SigninLogs'), /cluster/);
  assert.match(withQuery('workspace("other").SigninLogs'), /workspace/);
  assert.match(withQuery('macro-expand isfuzzy=true X as T (T)'), /macro-expand/);
  assert.match(withQuery('SigninLogs | evaluate'), /without one of the allowed plugins/);
  assert.match(withQuery('SigninLogs | evaluate http_request("https://x")'), /http_request/);
  assert.match(withQuery('SigninLogs | evaluate bag_unpack(d) | evaluate r("x")'), /r plugin/);
  // Backslash before newline or unclosed verbatim string across lines must not mask commands:
  assert.match(withQuery('SigninLogs | where x == "\\\n; .drop table T\n"'), /management command/);
  assert.match(withQuery('SigninLogs | where x == @"\n; .drop table T\n"'), /management command/);
  // Allowed plugins, strings containing forbidden words, multi-line & verbatim strings must pass:
  assert.equal(withQuery('SigninLogs | where Msg != "cluster(\'x\'); .drop" | evaluate bag_unpack(Details)'), '');
  assert.equal(withQuery('SigninLogs | where Msg != @"a""b; .drop" | where Raw != ```.show; cluster("x")``` | where T != ~~~workspace("y")~~~'), '');
  assert.equal(withQuery('let cutoff = ago(1h); SigninLogs | where TimeGenerated > cutoff'), '');
  assert.equal(withQuery(['SigninLogs', '| where tolower(UserPrincipalName) in (accounts)', '| count']), '');
  // Lookup count, duplicate name, invalid name, invalid source:
  assert.match(problemText({ lookups: Array.from({ length: 6 }, (_, i) => ({ name: `q${i}`, source: 'sentinel', query: 'SigninLogs' })) }), /At most 5 lookups/);
  assert.match(problemText({ lookups: [{ name: 'q', source: 'sentinel', query: 'SigninLogs' }, { name: 'q', source: 'defender', query: 'DeviceEvents' }] }), /Two lookups are called "q"/);
  assert.match(problemText({ lookups: [{ name: 'BadName', source: 'sentinel', query: 'SigninLogs' }] }), /starting with a small letter/);
  assert.match(problemText({ lookups: [{ name: 'q', source: 'kusto', query: 'SigninLogs' }] }), /defender or sentinel/);
});

test('validates step limits, targets, approvals, parameters, tags, emails, owners and placeholders', () => {
  assert.match(problemText({ steps: Array.from({ length: 21 }, () => ({ do: 'revoke-sessions' })) }), /At most 20 steps/);
  assert.match(problemText({ steps: [{ do: 'revoke-sessions', to: 'devices' }] }), /isn't a valid target/);
  assert.match(problemText({ steps: [{ do: 'notify-teams', approval: 'required', with: { message: 'hi' } }] }), /never waits for approval/);
  assert.match(problemText({ steps: [{ do: 'notify-teams', when: { fact: 'user.isAdmin', is: true }, ifUnknown: 'ask', with: { message: 'hi' } }] }), /"ifUnknown" can't be "ask"/);
  assert.match(problemText({ steps: [{ do: 'revoke-sessions', to: 'usersWhoClicked', when: { fact: 'user.riskLevel', is: 'high' } }] }), /not for usersWhoClicked/);
  assert.match(problemText({ steps: [{ do: 'set-incident-severity', with: { severity: 'Critical' } }] }), /"severity" must be/);
  assert.match(problemText({ steps: [{ do: 'notify-teams', with: { message: 'hi', emailTo: ['not-an-email'] } }] }), /isn't an email address/);
  assert.equal(problemText({ steps: [{ do: 'notify-teams', with: { message: 'hi', emailTo: ['soc@example.org'] } }] }), '');
  assert.match(problemText({ steps: [{ do: 'assign-incident', with: { owner: 'not-a-user' } }] }), /sign-in name/);
  assert.match(problemText({ steps: [{ do: 'assign-incident', with: { owner: '{{user.name}}' } }] }), /placeholders like/);
  assert.equal(problemText({ steps: [{ do: 'assign-incident', with: { owner: 'soc@example.org' } }] }), '');
  assert.equal(problemText({ steps: [{ do: 'assign-incident', with: { owner: '11111111-2222-3333-4444-555555555555' } }] }), '');
  assert.match(problemText({ steps: [{ do: 'tag-incident', with: { tags: ['bad,tag'] } }] }), /no commas/);
  assert.match(problemText({ steps: [{ do: 'tag-incident', with: { tags: ['a'.repeat(101)] } }] }), /1 to 100 characters/);
  assert.match(problemText({ steps: [{ do: 'tag-incident', with: { tags: ['bad\ntag'] } }] }), /control characters/);
  assert.match(problemText({ steps: [{ do: 'revoke-sessions', because: 'x'.repeat(501) }] }), /most is 500/);
  assert.match(problemText({ steps: [{ do: 'notify-teams', with: { message: 'x'.repeat(1001) } }] }), /most is 1000/);
  assert.equal(problemText({ steps: [{ do: 'add-incident-task', with: { title: 't', description: 'x'.repeat(2500) } }] }), '');
  assert.match(problemText({ steps: [{ do: 'add-incident-task', with: { title: 't', description: 'x'.repeat(3001) } }] }), /most is 3000/);
});

test('validates condition operators, types, structure, and nesting depth', () => {
  const withWhen = (when, lookups = []) => problemText({ lookups, steps: [{ do: 'revoke-sessions', when }] });
  assert.match(withWhen({ fact: 'user.roles', is: 'Admin' }), /doesn't work with user\.roles/);
  assert.match(withWhen({ fact: 'user.enabled', contains: 'true' }), /doesn't work with user\.enabled/);
  assert.match(withWhen({ fact: 'user.jobTitle', atLeast: 'a' }), /doesn't work with user\.jobTitle/);
  assert.match(withWhen({ fact: 'signIns.count', atLeast: [1, 2] }), /takes one value/);
  assert.match(withWhen({ fact: 'signIns.count', atLeast: 1, atMost: 5 }), /Use only one of/);
  assert.match(withWhen({ fact: 'user.enabled', is: 'true' }), /without quotes|no quotes/);
  assert.match(withWhen({ fact: 'signIns.count', atLeast: Number.NaN }), /is a number/);
  assert.match(withWhen({ fact: 'indicator.type', is: 'hash' }), /ip, domain, url or file/);
  assert.equal(withWhen({ fact: 'indicator.type', is: 'file' }), '');
  assert.match(withWhen({ fact: 'lookup.q.Col', atLeast: 'abc' }, [{ name: 'q', source: 'sentinel', query: 'SigninLogs' }]), /is a number/);
  assert.equal(withWhen({ fact: 'lookup.q.Col', doesNotContain: 'test' }, [{ name: 'q', source: 'sentinel', query: 'SigninLogs' }]), '');
  assert.match(withWhen({ anyOf: [] }), /list of conditions is empty/);
  assert.match(withWhen({}), /needs "fact"/);
  assert.match(withWhen({ is: 'high' }), /needs "fact"/);
  assert.match(withWhen([{}]), /needs "fact"/);
  assert.match(withWhen({ fact: 'user.isAdmin', not: { fact: 'user.enabled', is: true }, is: true }), /Use only one of/);
  assert.match(withWhen({ not: { fact: 'user.isAdmin', is: true }, is: true }), /goes next to a "fact"/);
  // Nesting depth > 4:
  const tooDeep = { not: { not: { not: { not: { fact: 'user.isAdmin', is: true } } } } };
  assert.match(withWhen(tooDeep), /nested too deeply/);
  const maxDepthOk = { not: { not: { not: { fact: 'user.isAdmin', is: true } } } };
  assert.equal(withWhen(maxDepthOk), '');
});

test('handles malformed and adversarial inputs without crashing', () => {
  assert.equal(logic.readWhen(null), null);
  assert.equal(logic.readWhen('bad'), null);
  assert.equal(logic.readWhen(42), null);
  assert.equal(logic.readWhen([null]), null);
  assert.equal(logic.operatorOf(null), undefined);
  assert.equal(logic.factInfo(null), null);
  assert.equal(logic.factInfo('lookup.' + 'a'.repeat(35) + '.rows'), null);
  assert.equal(logic.slug(null), '');
  assert.equal(logic.slug(123), '');
  assert.deepEqual(logic.explainTrigger(null), []);
  assert.equal(logic.explainStep(null), 'Unknown action ""');
  assert.match(logic.explainStep({ do: 'revoke-sessions', when: null }), /if \?/);
  assert.ok(logic.problems(null).length > 0);
  assert.ok(logic.problems([]).length > 0);
  assert.ok(logic.problems({ ...basePlaybook(), trigger: 'bad', lookups: 'bad', limits: [], steps: [null, { do: 'revoke-sessions', when: null, with: 'bad' }] }).length > 0);
  assert.equal(logic.parseValue('user.enabled', 'is', ''), '');
  assert.equal(logic.parseValue('signIns.count', 'atLeast', '0x10'), '0x10');
});

test('lookup column operators include doesNotContain and writeTest handles edge cases', () => {
  assert.ok(logic.operatorsFor('lookup.q.Col').includes('doesNotContain'));
  assert.equal(logic.writeTest(basePlaybook({ trigger: { mustHave: ['app'] } })), null);
  assert.equal(logic.writeTest(basePlaybook({ steps: [{ do: 'revoke-sessions', when: { not: { fact: 'user.isAdmin', is: true } } }] })), null);
  const ipBlock = logic.writeTest(basePlaybook({ trigger: { mustHave: ['ip'] }, steps: [{ do: 'block-indicator' }] }));
  assert.ok(ipBlock.expect.approval.includes('block-indicator'));
  const clickers = logic.writeTest(basePlaybook({ steps: [{ do: 'revoke-sessions', to: 'usersWhoClicked' }] }));
  assert.equal(clickers.given['incident.usersWhoClickedCount'], 1);
  const openers = logic.writeTest(basePlaybook({ steps: [{ do: 'revoke-sessions', to: 'usersWhoOpened' }] }));
  assert.equal(openers.given['incident.usersWhoOpenedCount'], 1);
  assert.match(problemText({ steps: [{ do: 'revoke-sessions', to: 'usersWhoOpened', when: { fact: 'user.riskLevel', is: 'high' } }] }), /not for usersWhoOpened/);
  assert.ok(clickers.expect.automatic.includes('revoke-sessions'));
});

test('studio page has strict CSP, accessibility landmarks, and never uses unsafe HTML sinks', () => {
  const html = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
  const appJs = fs.readFileSync(path.join(__dirname, 'app.js'), 'utf8');
  const logicJs = fs.readFileSync(path.join(__dirname, 'logic.js'), 'utf8');
  assert.match(html, /<html lang="en">/);
  assert.match(html, /Content-Security-Policy[^>]*default-src 'none'/);
  assert.match(html, /Content-Security-Policy[^>]*base-uri 'none'/);
  assert.match(html, /Content-Security-Policy[^>]*form-action 'none'/);
  assert.match(html, /referrer[^>]*no-referrer/);
  assert.match(html, /class="skip-link" href="#main"/);
  assert.match(html, /<main id="main">/);
  assert.match(html, /id="open-error"[^>]*role="alert"/);
  assert.match(html, /id="test-status"[^>]*role="status"/);
  assert.match(html, /id="json"[^>]*aria-label=/);
  // Inline errors redraw on every keystroke, so they must not be live regions.
  assert.doesNotMatch(appJs, /'data-errors': where[^}]*(role|aria-live)/);
  // Every section aria-labelledby points to an existing heading ID.
  for (const m of html.matchAll(/<section\s+aria-labelledby="([^"]+)"/g)) {
    assert.match(html, new RegExp(`id="${m[1]}"`), m[1]);
  }
  // No inline event handlers or javascript: URLs in HTML.
  assert.doesNotMatch(html, /\son[a-z]+\s*=/i);
  assert.doesNotMatch(html, /javascript:/i);
  // No unsafe HTML sinks or blocking alert() dialogs in JS.
  for (const [name, src] of [['app.js', appJs], ['logic.js', logicJs]]) {
    assert.doesNotMatch(src, /\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval)\b/, name);
  }
  assert.doesNotMatch(appJs, /\balert\s*\(/);
});

test('studio/catalog.js stays exactly in sync with playbooks/catalog.json', () => {
  const catalogJson = JSON.parse(fs.readFileSync(path.join(root, 'playbooks', 'catalog.json'), 'utf8'));
  assert.deepEqual(globalThis.SOAR_CATALOG, catalogJson);
});

test('changing a step to a notification drops the "ask" that the page would no longer show', () => {
  const step = () => ({ do: 'revoke-sessions', approval: 'required', ifUnknown: 'ask', when: { fact: 'user.isAdmin', is: false } });
  const [card, other] = [step(), step()];
  logic.changeAction(card, 'notify-teams');
  logic.changeAction(other, 'disable-user');
  assert.deepEqual(card, { do: 'notify-teams', when: { fact: 'user.isAdmin', is: false } });
  assert.deepEqual(other, { do: 'disable-user', ifUnknown: 'ask', when: { fact: 'user.isAdmin', is: false } });
});

test('clean, helpers, explainStep, and writeTest cover remaining UI logic edge cases', () => {
  // clean strips default target, orphan ifUnknown, and everyIncident: false.
  const cleaned = logic.clean({
    ...basePlaybook({
      trigger: { everyIncident: false, severity: ['High'] },
      steps: [{ do: 'revoke-sessions', to: 'accounts', ifUnknown: 'ask', with: {} }],
    }),
  });
  assert.equal('everyIncident' in cleaned.trigger, false);
  assert.equal('to' in cleaned.steps[0], false);
  assert.equal('ifUnknown' in cleaned.steps[0], false);
  assert.equal('with' in cleaned.steps[0], false);

  // Helpers: showValue, label, isAutomatic.
  assert.equal(logic.showValue(['a', 'b']), 'a, b');
  assert.equal(logic.showValue(null), '');
  assert.equal(logic.showValue(false), 'false');
  assert.equal(logic.label('emailTo'), 'Email to');
  assert.equal(logic.isAutomatic({ do: 'revoke-sessions' }), true);
  assert.equal(logic.isAutomatic({ do: 'revoke-sessions', approval: 'required' }), false);
  assert.equal(logic.isAutomatic({ do: 'isolate-device' }), false);
  assert.equal(logic.isAutomatic(null), false);

  // Nested explainStep with anyOf and not.
  const desc = logic.explainStep({
    do: 'revoke-sessions',
    when: { anyOf: [{ fact: 'user.riskLevel', is: 'high' }, { not: { fact: 'user.enabled', is: true } }] },
    ifUnknown: 'ask',
  });
  assert.match(desc, /user\.riskLevel is high or not \(user\.enabled is true\)/);
  assert.match(desc, /can't be checked, ask/);

  // writeTest with isNot, doesNotContain, and anyOf conditions.
  const t1 = logic.writeTest(basePlaybook({
    steps: [{
      do: 'revoke-sessions',
      when: { anyOf: [{ fact: 'user.riskLevel', isNot: 'high' }, { fact: 'user.roles', doesNotContain: 'Global Administrator' }] },
    }],
  }));
  assert.ok(t1);
  assert.notEqual(t1.given['user.riskLevel'], 'high');
  assert.deepEqual(t1.given['user.roles'], []);
  assert.deepEqual(t1.expect.automatic, ['revoke-sessions']);
});

// Each of these is refused by the responder, so the page mustn't say there's nothing to fix.
test('the page and the real engine refuse the same mistakes', { skip: noEngine }, () => {
  const step = { do: 'revoke-sessions' };
  const q = { name: 'q', source: 'sentinel', query: 'SigninLogs' };
  const when = c => ({ steps: [{ ...step, when: c }] });
  const wrong = {
    'top-setting': { extra: 1 },
    'step-setting': { steps: [{ ...step, whne: { fact: 'user.isAdmin', is: false } }] },
    'action-setting': { steps: [{ ...step, with: { force: true } }] },
    'card-setting': { steps: [{ do: 'notify-teams', with: { message: 'm', mesage: 'm' } }] },
    'condition-setting': when({ fact: 'user.isAdmin', is: false, isnt: true }),
    'inner-condition': when({ anyOf: [{ fact: 'user.isAdmin', is: false, or: 1 }] }),
    'condition-blank': when({ fact: 'user.jobTitle', contains: [''] }),
    'condition-one-blank': when({ fact: 'user.jobTitle', contains: ['Chief', ' '] }),
    'condition-value': when({ fact: 'user.name', is: { a: 1 } }),
    'lookup-setting': { lookups: [{ ...q, lookback: 5 }] },
    'lookup-show': { lookups: [{ ...q, show: 'yes' }] },
    'lookup-resource': { lookups: [{ ...q, query: "resource('/subscriptions/x').SigninLogs" }] },
    'lookup-quoted-call': { lookups: [{ ...q, query: "['workspace']('x').SigninLogs" }] },
    'lookup-zero-width': { lookups: [{ ...q, query: "SigninLogs\u200b | count" }] },
    'pasted-alert-name': { trigger: { alertNameContains: ['Impossible\u00a0travel'] } },
    'pasted-condition': when({ fact: 'user.name', is: 'alice@contoso.com\u200b' }),
    'pasted-email': { steps: [{ do: 'notify-teams', with: { message: 'm', emailTo: ['soc@contoso.com\u200b'] } }] },
    'lookup-invisible': { lookups: [{ ...q, query: "SigninLogs //\u2028| union SigninLogs" }] },
    'limit-setting': { limits: { maxRuns: 5 } },
    'reason-type': { steps: [{ ...step, because: 5 }] },
    'trigger-list': { trigger: { severity: 'High' } },
    'trigger-blank': { trigger: { severity: ['High'], tagged: ['x', ' '] } },
    'trigger-blank-not': { trigger: { severity: ['High'], notTagged: [' '] } },
    // Somebody had the page write a test, and then removed what it was about.
    'test-of-removed-step': { tests: [{ name: 't', incident: { alertName: 'a' }, expect: { approval: ['disable-user'] } }] },
    'test-of-removed-lookup': { tests: [{ name: 't', incident: { alertName: 'a' }, given: { 'lookup.gone.rows': 3 }, expect: { automatic: ['revoke-sessions'] } }] },
  };
  const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'studio-'));
  try {
    fs.mkdirSync(path.join(dir, 'playbooks'));
    const make = (id, change) => ({ id, name: 'A', description: 'd', owner: 'o', trigger: { everyIncident: true }, steps: [step], ...change });
    const all = { ...wrong, fine: { lookups: [{ ...q, query: "SigninLogs\n\n| where bag['resource'] in ('a', 'b') and note == @'it''s'" }],
      tests: [{ name: 't', incident: { alertName: 'a', accounts: ['alice@contoso.com'] }, given: { 'lookup.q.rows': 3, 'user.riskLevel': 'high' }, expect: { automatic: ['revoke-sessions'] } }] } };
    for (const [id, change] of Object.entries(all)) fs.writeFileSync(path.join(dir, 'playbooks', `${id}.json`), logic.toJson(make(id, change)));
    const { playbooks } = JSON.parse(spawnSync(dotnet, [soarDll, 'check', '--root', dir, '--json'], { encoding: 'utf8' }).stdout);
    assert.equal(playbooks.length, Object.keys(all).length);
    for (const { id, ok } of playbooks) {
      assert.equal(ok, id === 'fine', `engine: ${id}`);
      assert.equal(logic.problems(make(id, all[id])).length === 0, ok, `page: ${id}`);
    }
  } finally {
    fs.rmSync(dir, { recursive: true });
  }
});

// The page's own idea of what will happen, checked against the real engine.
test('the tests it writes pass in the real engine', { skip: noEngine }, () => {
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
      execFileSync(dotnet, [soarDll, 'check', '--root', dir], { encoding: 'utf8' });
    } catch (e) {
      assert.fail(e.stdout.split('\n').filter(l => !l.startsWith('ok')).join('\n'));
    }
  } finally {
    fs.rmSync(dir, { recursive: true });
  }
});

test('starter recipes are valid, have distinct IDs, and never claim an action was already done', () => {
  assert.ok(logic.RECIPES.length >= 6);
  const ids = new Set();
  for (const r of logic.RECIPES) {
    assert.ok(r.id && r.title && r.category && r.summary, r.id);
    assert.equal(ids.has(r.id), false, `duplicate recipe ${r.id}`);
    ids.add(r.id);
    assert.deepEqual(logic.problems(r.playbook), [], r.id);
    for (const s of r.playbook.steps) {
      if (s.do === 'notify-teams') {
        assert.doesNotMatch(
          s.with.message,
          /\b(has|have|had|was|is|are) (now |already )?(been )?(signed out|isolated|disabled|blocked|quarantined|deleted|removed|revoked|contained)\b/i,
          r.id,
        );
      }
    }
    const sim = logic.simulate(r.playbook, logic.defaultScenario(r.playbook));
    assert.equal(sim.matched, true, r.id);
    assert.ok(sim.automatic.length + sim.approval.length > 0, r.id);
  }
});

test('simulator explains trigger misses, evaluates three-valued conditions, safety rules, and templates', () => {
  // Trigger miss reasons:
  const p = basePlaybook({
    trigger: {
      alertNameContains: ['ransomware'],
      severity: ['High'],
      products: ['Microsoft Defender for Endpoint'],
      tactics: ['Impact'],
      mustHave: ['device'],
      tagged: ['prod'],
      notTagged: ['ignore'],
    },
  });
  const miss = logic.simulate(p, { alertName: 'Ordinary login', severity: 'Low', products: [], tactics: [], entities: [], tags: ['ignore'] });
  assert.equal(miss.matched, false);
  assert.ok(miss.triggerReasons.some(r => /excluded tag "ignore"/.test(r)));
  assert.ok(miss.triggerReasons.some(r => /Alert name doesn't contain/.test(r)));
  assert.ok(miss.triggerReasons.some(r => /Severity is Low/.test(r)));
  assert.ok(miss.triggerReasons.some(r => /Missing required entity: device/.test(r)));

  // Three-valued logic (not unknown = unknown; ifUnknown ask vs skip):
  const condPb = basePlaybook({
    steps: [
      { do: 'revoke-sessions', when: { not: { fact: 'user.isAdmin', is: true } }, ifUnknown: 'ask', because: 'Check {{user.name}}' },
      { do: 'tag-incident', when: { anyOf: [{ fact: 'user.riskLevel', is: 'high' }, { fact: 'time.businessHours', is: false }] }, with: { tags: ['urgent'] } },
      { do: 'notify-teams', with: { message: 'Alert for {{user.name}} ({{user.department}})' } },
    ],
  });
  const unk = logic.simulate(condPb, { alertName: 'Test', severity: 'High', entities: ['account'], given: { 'time.businessHours': false } });
  assert.equal(unk.matched, true);
  assert.deepEqual(unk.approval, ['revoke-sessions']);
  assert.deepEqual(unk.automatic, ['tag-incident', 'notify-teams']);
  assert.match(unk.steps[0].note, /user\.isAdmin isn't known/);
  assert.equal(unk.steps[0].reason, 'Check alice@contoso.com');
  assert.equal(unk.steps[2].detail, 'Alert for alice@contoso.com (unknown)');

  // Built-in safety rules: block-indicator (IP always asks, TI file auto, non-TI file asks), soft-delete-email, close-incident:
  const indPb = basePlaybook({ steps: [{ do: 'block-indicator' }] });
  const ipSim = logic.simulate(indPb, { alertName: 'a', entities: ['ip'], given: { 'indicator.threatIntelMatch': true } });
  assert.deepEqual(ipSim.approval, ['block-indicator']);
  const fileNoTi = logic.simulate(indPb, { alertName: 'a', entities: ['file'], given: { 'indicator.threatIntelMatch': false } });
  assert.deepEqual(fileNoTi.approval, ['block-indicator']);
  const fileTi = logic.simulate(indPb, { alertName: 'a', entities: ['file'], given: { 'indicator.threatIntelMatch': true } });
  assert.deepEqual(fileTi.automatic, ['block-indicator']);

  const mailPb = basePlaybook({ steps: [{ do: 'soft-delete-email' }] });
  assert.deepEqual(logic.simulate(mailPb, { alertName: 'a', entities: ['email'], given: { 'email.isMalicious': false } }).approval, ['soft-delete-email']);
  assert.deepEqual(logic.simulate(mailPb, { alertName: 'a', entities: ['email'], given: { 'email.isMalicious': true } }).automatic, ['soft-delete-email']);

  const closePb = basePlaybook({ steps: [{ do: 'close-incident', with: { classification: 'BenignPositive', comment: 'quiet' } }] });
  assert.deepEqual(logic.simulate(closePb, { alertName: 'a', entities: ['account'], given: { 'incident.involvesProtectedIdentity': true } }).automatic, []);
  assert.deepEqual(logic.simulate(closePb, { alertName: 'a', entities: ['account'], given: { 'incident.involvesProtectedIdentity': false } }).automatic, ['close-incident']);

  // referencedFacts includes condition/safety facts and excludes derived incident facts:
  const ref = logic.referencedFacts(condPb);
  assert.ok(ref.includes('user.isAdmin'));
  assert.ok(ref.includes('user.riskLevel'));
  assert.ok(ref.includes('time.businessHours'));
  assert.ok(ref.includes('user.department'));
  assert.equal(ref.includes('user.name'), false);
});

test('every starter recipe and simulation-generated test passes in the real C# engine', { skip: noEngine }, () => {
  const dir = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'studio-sim-'));
  try {
    fs.mkdirSync(path.join(dir, 'playbooks'));
    for (const r of logic.RECIPES) {
      const scenario = logic.defaultScenario(r.playbook);
      const positive = logic.testFromSimulation(r.playbook, scenario, 'Default recipe scenario');
      assert.ok(positive, r.id);
      const tests = [positive];
      // Also generate a negative (runs: false) test when the trigger is narrowable.
      if (!r.playbook.trigger.everyIncident) {
        const negScenario = {
          alertName: 'Unrelated benign heartbeat',
          severity: r.playbook.trigger.severity?.includes('Informational') ? 'High' : 'Informational',
          products: [],
          tactics: [],
          tags: r.playbook.trigger.notTagged ? [r.playbook.trigger.notTagged[0]] : [],
          entities: [],
          given: {},
        };
        const negative = logic.testFromSimulation(r.playbook, negScenario, 'Ignores unrelated incident');
        assert.ok(negative && negative.expect.runs === false, r.id);
        tests.push(negative);
      }
      fs.writeFileSync(path.join(dir, 'playbooks', `${r.id}.json`), logic.toJson({ ...r.playbook, tests }));
    }

    // Also verify all library playbooks simulated with defaultScenario match the real engine.
    for (const [, p] of library) {
      const sc = logic.defaultScenario(p);
      const t = logic.testFromSimulation(p, sc, 'Simulated default');
      if (!t) continue;
      fs.writeFileSync(path.join(dir, 'playbooks', `lib-${p.id}.json`), logic.toJson({ ...p, id: `lib-${p.id}`, tests: [t] }));
    }

    try {
      execFileSync(dotnet, [soarDll, 'check', '--root', dir], { encoding: 'utf8' });
    } catch (e) {
      assert.fail(e.stdout.split('\n').filter(l => !l.startsWith('ok')).join('\n'));
    }
  } finally {
    fs.rmSync(dir, { recursive: true });
  }
});
