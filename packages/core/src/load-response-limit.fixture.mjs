import assert from 'node:assert/strict';
import test from 'node:test';
import {
  documentFixture,
  linkLoads,
  replicaOf,
  syntheticText,
} from '../../../verification/fixtures.mjs';

// MAX_DOCUMENT_LOAD_RESPONSE_SIZE
const LOAD_LIMIT = 10 * 1024 * 1024;
const warnings = [];
for (const method of ['log', 'info', 'debug', 'error'])
  console[method] = () => {};
console.warn = (...args) => warnings.push(args.map(String).join(' '));

test('a writer whose load response exceeds the load limit reports it instead of failing silently', async (t) => {
  const writer = await documentFixture({ adapter: 'yjs', index: 1 });
  const device = await replicaOf(writer, 2, { adapter: 'yjs' });
  t.after(() => Promise.all([writer.close(), device.close()]));
  // Each edit fits a frame; together they exceed one load response.
  for (let i = 0; i < 9; i++)
    await writer.document.change((doc) =>
      doc.getMap('root').set(`large${i}`, syntheticText(1_000_000, i + 1)),
    );
  linkLoads(device, writer);

  await assert.rejects(device.document.load());
  assert.equal(
    device.document.document.getMap('root').get('large8'),
    undefined,
  );
  assert.ok(
    warnings.some((warning) =>
      /is \d+ bytes, over the \d+-byte load limit/.test(warning),
    ),
  );
  assert.ok(
    warnings.some((warning) =>
      warning.includes(
        `was empty although its responder advertised the document; the responder declined to serve it, as it does, with a warning that names the size, when the response would exceed the ${LOAD_LIMIT}-byte load limit`,
      ),
    ),
  );
});
