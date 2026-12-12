// Focused lifecycle checks for the production browser helper; no browser or device is driven.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

const source = readFileSync(new URL('../../src/portal/auth.js', import.meta.url), 'utf8');
const started = { ceremony: 'one-time-ceremony', public_key: { challenge: 'AQ', user: { id: 'Ag' } } };
const credential = { id: 'Aw', rawId: new Uint8Array([3]).buffer, type: 'public-key',
  response: { attestationObject: new Uint8Array([4]).buffer, clientDataJSON: new Uint8Array([5]).buffer } };
const deferred = () => { let resolve; const promise = new Promise((done) => { resolve = done; }); return { promise, resolve }; };
function helper(create, { get, api, secure = true, timer = () => 0 } = {}) {
  const window = { addEventListener() {}, PublicKeyCredential: api };
  runInNewContext(source, { window, navigator: { credentials: { create, get } },
    document: { querySelector: () => ({ content: '/' }), querySelectorAll: () => [], getElementById: () => null,
      addEventListener() {} },
    AbortController, DOMException, Uint8Array, atob, btoa, performance,
    setTimeout: timer, clearTimeout() {}, isSecureContext: secure });
  return window.RiAuth;
}

test('native dismissal retries cached options; explicit cancellation consumes them and starts afresh', async () => {
  let prompts = 0, starts = 0, finishes = 0;
  const cancelled = [];
  const auth = helper(async () => {
    if (++prompts <= 2) throw new DOMException('Dismissed', 'NotAllowedError');
    return credential;
  });
  const flow = auth.passkeyFlow(async () => { starts += 1; return started; }, async () => { finishes += 1; }, true,
    async (options) => { cancelled.push(options.ceremony); });
  await assert.rejects(flow(), { name: 'NotAllowedError' });
  await assert.rejects(flow(), { name: 'NotAllowedError' });
  assert.equal(starts, 1); assert.equal(finishes, 0);
  assert.equal(await flow.cancel(), true);
  assert.deepEqual(cancelled, [started.ceremony]);
  await flow();
  assert.equal(starts, 2); assert.equal(finishes, 1);
});

test('cancel aborts an open authenticator and blocks a late credential response from finishing', async () => {
  const prompt = deferred(), opened = deferred();
  let signal, finishes = 0, cancels = 0;
  const auth = helper((options) => { signal = options.signal; opened.resolve(); return prompt.promise; });
  const flow = auth.passkeyFlow(async () => started, async () => { finishes += 1; }, true, async () => { cancels += 1; });
  const pending = flow();
  await opened.promise;
  await flow.cancel();
  assert.equal(signal.aborted, true);
  prompt.resolve(credential);
  await assert.rejects(pending, { name: 'AbortError' });
  assert.equal(finishes, 0); assert.equal(cancels, 1);
});

test('cancel while options are loading consumes the response without opening an authenticator', async () => {
  const options = deferred();
  let prompts = 0, finishes = 0, cancels = 0;
  const auth = helper(async () => { prompts += 1; return credential; });
  const flow = auth.passkeyFlow(() => options.promise, async () => { finishes += 1; }, true, async () => { cancels += 1; });
  const pending = flow();
  await flow.cancel(); options.resolve(started);
  await assert.rejects(pending, { name: 'AbortError' });
  assert.equal(prompts, 0); assert.equal(finishes, 0); assert.equal(cancels, 1);
});

test('a submitted finish cannot be reported as cancelled or replayed', async () => {
  const finish = deferred(), submitted = deferred();
  let finishes = 0, cancels = 0;
  const auth = helper(async () => credential);
  const flow = auth.passkeyFlow(async () => started, async () => {
    finishes += 1; submitted.resolve(); return finish.promise;
  }, true, async () => { cancels += 1; });
  const pending = flow();
  await submitted.promise;
  assert.equal(flow.finishing, true);
  assert.equal(await flow.cancel(), false);
  await assert.rejects(flow(), { name: 'InvalidStateError' });
  finish.resolve({ registered: true });
  assert.deepEqual(await pending, { registered: true });
  assert.equal(finishes, 1); assert.equal(cancels, 0); assert.equal(flow.finishing, false);
});

const username = { value: '', form: { contains: () => false } };
const assertion = { ...credential, response: { ...credential.response, authenticatorData: new Uint8Array([6]).buffer,
  signature: new Uint8Array([7]).buffer } };
const modern = { getClientCapabilities: async () => ({ immediateGet: true, conditionalGet: true }) };
const autofill = { isConditionalMediationAvailable: async () => true };
const verify = (submit) => submit();

test('an immediate offer submits just the selected assertion, once per sign-in', async () => {
  let starts = 0, finishes = 0;
  const requests = [];
  const auth = helper(null, { api: modern, get: async (request) => { requests.push(request); return assertion; } });
  const flow = auth.passkeyFlow(async () => { starts += 1; return started; }, async (result, options) => {
    finishes += 1; assert.equal(result.id, assertion.id); assert.equal(options, started);
  });
  await Promise.all([flow.offer(username, verify), flow.offer(username, verify)]);
  await flow.offer(username, verify);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].uiMode, 'immediate'); assert.equal(requests[0].mediation, undefined);
  assert.equal(starts, 1); assert.equal(finishes, 1);
});

test('no immediate match falls back quietly to autofill and dismissal never reopens the chooser', async () => {
  const requests = [];
  let starts = 0, finishes = 0;
  const auth = helper(null, { api: modern, get: async (request) => {
    requests.push(request.uiMode || request.mediation || 'manual');
    if (requests.length < 3) throw new DOMException('Dismissed', 'NotAllowedError');
    return assertion;
  } });
  const flow = auth.passkeyFlow(async () => { starts += 1; return started; }, async () => { finishes += 1; });
  await flow.offer(username, verify);
  await flow.offer(username, verify);
  assert.deepEqual(requests, ['immediate', 'conditional']);
  assert.equal(finishes, 0);
  await flow();
  assert.deepEqual(requests, ['immediate', 'conditional', 'manual']);
  assert.equal(starts, 1); assert.equal(finishes, 1);
});

test('missing support, an insecure context, a pinned user and enrollment never start an offer', async () => {
  let starts = 0;
  for (const [api, secure, readOnly, enrolling] of [
    [undefined, true], [{}, true], [modern, false], [modern, true, true], [modern, true, false, true],
    [{ getClientCapabilities: async () => { throw new Error(); }, isConditionalMediationAvailable: async () => false }, true]
  ]) {
    const auth = helper(null, { api, secure, get: async () => assertion });
    const flow = auth.passkeyFlow(async () => { starts += 1; return started; }, async () => {}, enrolling);
    await flow.offer({ ...username, readOnly }, verify);
  }
  assert.equal(starts, 0);
});

test('no modal when the form is already in use or the page requests autofill only', async () => {
  for (const [input, immediate] of [[{ ...username, value: 'typed' }, true], [{ form: { contains: () => true } }, true], [username, false]]) {
    const requests = [];
    const auth = helper(null, { api: modern, get: async (request) => { requests.push(request); return assertion; } });
    let finishes = 0;
    await auth.passkeyFlow(async () => started, async () => { finishes += 1; }).offer(input, verify, immediate);
    assert.equal(requests.length, 1); assert.equal(requests[0].mediation, 'conditional');
    assert.equal(requests[0].uiMode, undefined); assert.equal(finishes, 1);
  }
});

test('a click takes over the pending request synchronously and a late suggestion is ignored', async () => {
  let starts = 0, finishes = 0, cancels = 0;
  const requests = [], opened = deferred(), prompt = deferred();
  const auth = helper(null, { api: autofill, get: (request) => {
    requests.push(request);
    if (request.mediation === 'conditional') { opened.resolve(); return prompt.promise; }
    return Promise.resolve(assertion);
  } });
  const flow = auth.passkeyFlow(async () => { starts += 1; return started; }, async () => { finishes += 1; },
    false, async () => { cancels += 1; });
  const pending = flow.offer(username, verify);
  await opened.promise;
  const manual = flow();
  assert.equal(requests.length, 2); assert.equal(requests[0].signal.aborted, true);
  assert.equal(requests[1].mediation, undefined); assert.equal(requests[1].signal.aborted, false);
  prompt.resolve(assertion);
  await Promise.all([manual, pending]);
  assert.equal(starts, 1); assert.equal(finishes, 1); assert.equal(cancels, 0);
});

test('a click during the options fetch shares the request and opens only the manual prompt', async () => {
  const loading = deferred(), options = deferred(), requests = [];
  let starts = 0, finishes = 0;
  const auth = helper(null, { api: modern, get: async (request) => { requests.push(request); return assertion; } });
  const flow = auth.passkeyFlow(() => { starts += 1; loading.resolve(); return options.promise; }, async () => { finishes += 1; });
  const pending = flow.offer(username, verify);
  await loading.promise;
  const manual = flow();
  options.resolve(started);
  await Promise.all([manual, pending]);
  assert.equal(starts, 1); assert.equal(finishes, 1); assert.equal(requests.length, 1);
  assert.equal(requests[0].uiMode, undefined); assert.equal(requests[0].mediation, undefined);
});

test('leaving during browser feature detection cannot start a late offer', async () => {
  const checking = deferred();
  let starts = 0;
  const auth = helper(null, { api: { isConditionalMediationAvailable: () => checking.promise }, get: async () => assertion });
  const flow = auth.passkeyFlow(async () => { starts += 1; return started; }, async () => {});
  const pending = flow.offer(username, verify);
  await flow.cancel();
  checking.resolve(true); await pending;
  assert.equal(starts, 0);
});

test('expired autofill aborts and discards its challenge without blocking a new sign-in', async () => {
  const opened = deferred(), prompt = deferred();
  let timer, signal, finishes = 0, cancels = 0;
  const auth = helper(null, { api: autofill, timer: (callback) => { timer = callback; }, get: (request) => {
    signal = request.signal; opened.resolve(); return prompt.promise;
  } });
  const flow = auth.passkeyFlow(async () => started, async () => { finishes += 1; }, false, async () => { cancels += 1; });
  const pending = flow.offer(username, verify);
  await opened.promise;
  timer(); assert.equal(signal.aborted, true);
  prompt.resolve(assertion); await pending;
  assert.equal(finishes, 0); assert.equal(cancels, 1);
});
