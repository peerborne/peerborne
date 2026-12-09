import { describe, expect, test } from '@jest/globals';
import {
  DEFAULT_DOCUMENT_TOPIC_PREFIX,
  defaultDocumentPubsubConfig,
} from './document-topic.js';
import { runNodeTestFixture } from './__testutils__/node-test-fixture.js';

describe('document topic defaults', () => {
  test('provides the shared document-topic defaults', () => {
    expect(defaultDocumentPubsubConfig()).toEqual({
      pubsubDocumentPrefix: DEFAULT_DOCUMENT_TOPIC_PREFIX,
    });
  });

  test('imports native ESM browser and Node builders with the same document topics', async () => {
    const fixture = `${__dirname}/document-topic-defaults.fixture.mjs`;
    await runNodeTestFixture(fixture, 60_000, undefined, ['--import', 'tsx']);
  }, 70_000);

  test('returns a fresh bundle so caller mutation cannot change later defaults', () => {
    const first = defaultDocumentPubsubConfig() as {
      pubsubDocumentPrefix: string;
    };
    first.pubsubDocumentPrefix = '/custom/';

    expect(defaultDocumentPubsubConfig().pubsubDocumentPrefix).toBe(
      DEFAULT_DOCUMENT_TOPIC_PREFIX,
    );
  });
});
