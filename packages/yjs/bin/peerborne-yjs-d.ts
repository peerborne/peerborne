#!/usr/bin/env node

import { runPeerborneDaemon } from '@peerborne/core/node';
import {
  YjsACLProvider,
  YjsJSONSerializer,
  YjsKeychainProvider,
  YjsProvider,
} from '../src/index.js';

void runPeerborneDaemon({
  binaryName: 'peerborne-yjs-d',
  packageMetaUrl: import.meta.url,
  createAdapters: () => ({
    crdt: new YjsProvider(),
    serializer: new YjsJSONSerializer(),
    acl: new YjsACLProvider(),
    keychain: new YjsKeychainProvider(),
  }),
});
