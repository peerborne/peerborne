#!/usr/bin/env node

import { runPeerborneDaemon } from '@peerborne/core/node';
import {
  AutomergeACLProvider,
  AutomergeJSONSerializer,
  AutomergeKeychainProvider,
  AutomergeProvider,
} from '../src/index.js';

void runPeerborneDaemon({
  binaryName: 'peerborne-automerge-d',
  packageMetaUrl: import.meta.url,
  createAdapters: () => ({
    crdt: new AutomergeProvider(),
    serializer: new AutomergeJSONSerializer(),
    acl: new AutomergeACLProvider(),
    keychain: new AutomergeKeychainProvider(),
  }),
});
