// node --test gui/dev/profile-switch.test.mjs
import assert from 'node:assert/strict';
import test from 'node:test';

globalThis.window = {};
globalThis.localStorage = { getItem: () => null };
const { activateProfile, on, state } = await import('../ui/js/store.js');

test('profile activation blocks overlapping requests and always unlocks on completion', async (t) => {
  const events = [];
  const off = on('profile-switch', (busy) => events.push(busy));
  t.after(off);
  const pending = [];
  t.mock.method(globalThis, 'fetch', (url, init) => new Promise((resolve) => {
    assert.equal(init.method, 'PUT');
    assert.equal(url, '/ferry/profiles/a%2Fb/activate');
    pending.push(resolve);
  }));

  for (const status of [409, 204]) {
    const action = activateProfile('a/b');
    assert.equal(state.switchingProfile, true);
    await assert.rejects(activateProfile('second'), /正在切换订阅/);
    assert.equal(pending.length, 1);
    pending.shift()(new Response(null, { status }));
    if (status === 409) await assert.rejects(action, { status: 409 });
    else await action;
    assert.equal(state.switchingProfile, false);
  }
  assert.deepEqual(events, [true, false, true, false]);
});
