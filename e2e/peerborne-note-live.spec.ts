import {
  expect,
  test,
  type Browser,
  type BrowserContext,
  type Page,
} from '@playwright/test';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

test.use({ trace: 'off', screenshot: 'off', video: 'off' });

let lastTestFinishedAt: number | undefined;

function savedNoteButton(page: Page) {
  return page.getByRole('button', {
    name: /^Open (?:saved note(?: \d+)?$|note added )/u,
  });
}


test.beforeEach(async () => {
  if (
    process.env.PEERBORNE_NOTE_LIVE_URL?.startsWith('http://127.0.0.1:') &&
    process.env.PEERBORNE_NOTE_PUBLIC_RELAY !== '1'
  )
    return;
  const cooldownFile = process.env.PEERBORNE_NOTE_LIVE_COOLDOWN_FILE;
  if (cooldownFile) {
    try {
      const previous = Number(await readFile(cooldownFile, 'utf8'));
      if (!Number.isSafeInteger(previous) || previous < 0)
        throw new Error('Invalid public-relay session cooldown');
      lastTestFinishedAt = previous;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
    }
  }
  if (lastTestFinishedAt === undefined) return;
  // Separate independent sessions to respect the public demo relay's burst cap.
  const cooldown = Math.max(0, 60_000 - (Date.now() - lastTestFinishedAt));
  if (cooldown > 0)
    await new Promise((resolve) => setTimeout(resolve, cooldown));
});

test.afterEach(async () => {
  lastTestFinishedAt = Date.now();
  const cooldownFile = process.env.PEERBORNE_NOTE_LIVE_COOLDOWN_FILE;
  if (cooldownFile) await writeFile(cooldownFile, String(lastTestFinishedAt));
});

function failOnRuntimeErrors(page: Page, errors: string[] = []): string[] {
  page.on('pageerror', (error) => errors.push(`pageerror: ${error.message}`));
  page.on('console', (message) => {
    if (message.type() === 'error') {
      errors.push(`console: ${message.text()}`);
    }
  });
  return errors;
}

async function recoveryDiagnostics(page: Page) {
  const transport = { sockets: 0, sent: 0, received: 0, closed: 0 };
  page.on('websocket', (socket) => {
    transport.sockets++;
    socket.on('framesent', () => transport.sent++);
    socket.on('framereceived', () => transport.received++);
    socket.on('close', () => transport.closed++);
  });
  await page.addInitScript(() => {
    const operations = Object.fromEntries(
      ['sign', 'verify', 'encrypt', 'decrypt'].map((name) => [
        name,
        { calls: 0, failures: 0 },
      ]),
    );
    Reflect.set(window, 'peerborneRecoveryDiagnostics', operations);
    for (const name of ['sign', 'verify', 'encrypt', 'decrypt'] as const) {
      const native = crypto.subtle[name];
      Object.defineProperty(crypto.subtle, name, {
        configurable: true,
        value: async (...args: unknown[]) => {
          operations[name].calls++;
          try {
            return await Reflect.apply(native, crypto.subtle, args);
          } catch (error) {
            operations[name].failures++;
            throw error;
          }
        },
      });
    }
  });
  return async () => ({
    transport,
    browser: await page.evaluate(() => ({
      crypto: Reflect.get(window, 'peerborneRecoveryDiagnostics'),
      visibility: document.visibilityState,
      online: navigator.onLine,
    })),
  });
}

async function createSharedNote(page: Page, role: 'Editor' | 'Reader') {
  await page.goto('/');
  await expect(
    page.getByRole('button', { name: 'Create a note' }),
  ).toBeEnabled();
  await page.getByRole('button', { name: 'Create a note' }).click();
  const editor = page.getByRole('textbox', { name: 'Note text' });
  await expect(editor).toBeEditable();
  const initial = `Founder ${crypto.randomUUID()}`;
  await editor.fill(initial);
  await expect(
    page.getByText('Saved in this browser', { exact: true }),
  ).toBeVisible();
  if (role === 'Reader') {
    await page.getByRole('radio', { name: /Reader/u }).check();
  }
  await page.getByRole('button', { name: 'Create 15-minute link' }).click();
  const link = page.getByRole('textbox', { name: 'Invitation link' });
  await expect(link).toBeVisible();
  await expect(
    page.getByText(
      `Grants ${role === 'Reader' ? 'read-only' : 'editing'} access.`,
    ),
  ).toBeVisible();
  return { editor, initial, invitationUrl: await link.inputValue() };
}

test('deployed editor invitation converges fresh edits in both directions', async ({
  browser,
}) => {
  const founderContext = await browser.newContext();
  const profile = await mkdtemp(join(tmpdir(), 'peerborne-note-editor-'));
  let recipientContext = await browser
    .browserType()
    .launchPersistentContext(profile);
  const founder = await founderContext.newPage();
  let recipient = await recipientContext.newPage();
  let founderSockets = 0;
  founder.on('websocket', () => {
    founderSockets++;
  });
  const founderErrors = failOnRuntimeErrors(founder);
  const recipientErrors = failOnRuntimeErrors(recipient);

  await recipient.addInitScript(() => {
    const original = IDBObjectStore.prototype.put;
    IDBObjectStore.prototype.put = function (
      ...args: Parameters<IDBObjectStore['put']>
    ) {
      if (
        this.name === 'documents' &&
        (window as unknown as { failNoteWrites?: boolean }).failNoteWrites
      ) {
        this.transaction.abort();
        throw new DOMException(
          'Injected note write failure',
          'QuotaExceededError',
        );
      }
      return Reflect.apply(original, this, args);
    };
  });

  try {
    const shared = await createSharedNote(founder, 'Editor');
    expect(new URL(shared.invitationUrl).hash.startsWith('#invite=')).toBe(
      true,
    );

    await recipient.goto(shared.invitationUrl);
    await expect.poll(() => new URL(recipient.url()).hash).toBe('');
    await expect(
      recipient.getByText('Can edit', { exact: true }),
    ).toBeVisible();
    await recipient.evaluate(() => {
      (window as unknown as { failNoteWrites?: boolean }).failNoteWrites = true;
    });
    await recipient.getByRole('button', { name: 'Accept invitation' }).click();
    const recipientEditor = recipient.getByRole('textbox', {
      name: 'Note text',
    });
    await expect(recipientEditor).toHaveValue(shared.initial);
    const retry = recipient.getByRole('button', {
      name: 'Retry saving',
      exact: true,
    });
    await expect(retry).toBeVisible();
    await retry.evaluate((button) => {
      button.addEventListener(
        'click',
        () => {
          (window as unknown as { failNoteWrites?: boolean }).failNoteWrites =
            false;
        },
        { capture: true, once: true },
      );
    });
    await retry.click();
    await expect(
      recipient.getByText('Saved in this browser', { exact: true }),
    ).toBeVisible();

    const recipientEdit = `Recipient ${crypto.randomUUID()}`;
    await recipientEditor.fill(recipientEdit);
    await expect(
      recipient.getByText('Saved in this browser', { exact: true }),
    ).toBeVisible();
    await expect(shared.editor).toHaveValue(recipientEdit);

    const founderEdit = `Founder again ${crypto.randomUUID()}`;
    await shared.editor.fill(founderEdit);
    await expect(
      founder.getByText('Saved in this browser', { exact: true }),
    ).toBeVisible();
    await expect(recipientEditor).toHaveValue(founderEdit);
    const healthySockets = founderSockets;
    await new Promise((resolve) => setTimeout(resolve, 12_000));
    expect(founderSockets).toBe(healthySockets);

    await recipientContext.close();
    const offlineEdit = `While editor was closed ${crypto.randomUUID()}`;
    await shared.editor.fill(offlineEdit);
    await expect(
      founder.getByText('Saved in this browser', { exact: true }),
    ).toBeVisible();
    recipientContext = await browser
      .browserType()
      .launchPersistentContext(profile);
    recipient = await recipientContext.newPage();
    failOnRuntimeErrors(recipient, recipientErrors);
    const diagnostics = await recoveryDiagnostics(recipient);
    await recipient.goto(new URL(shared.invitationUrl).origin);
    await savedNoteButton(recipient).click();
    const restoredEditor = recipient.getByRole('textbox', {
      name: 'Note text',
    });
    try {
      await expect(restoredEditor).toHaveValue(offlineEdit);
    } catch (error) {
      console.info(
        'Note recovery counters',
        JSON.stringify(await diagnostics()),
      );
      throw error;
    }
    await expect(restoredEditor).toBeEditable();
    const resumedEdit = `Resumed editor ${crypto.randomUUID()}`;
    await restoredEditor.fill(resumedEdit);
    await expect(shared.editor).toHaveValue(resumedEdit);

    expect(founderErrors, 'founder runtime errors').toEqual([]);
    expect(recipientErrors, 'recipient runtime errors').toEqual([]);
  } finally {
    await recipientContext.close();
    await rm(profile, { recursive: true, force: true });
    await founderContext.close();
  }
});

test('deployed founding browser resumes invitations and live sharing after full restarts', async ({
  browser,
  baseURL,
}) => {
  const profile = await mkdtemp(join(tmpdir(), 'peerborne-note-founder-'));
  let founderContext = await browser
    .browserType()
    .launchPersistentContext(profile, {
      baseURL,
    });
  const recipientContext = await browser.newContext();
  let founder = await founderContext.newPage();
  const recipient = await recipientContext.newPage();
  const founderErrors = failOnRuntimeErrors(founder);
  const recipientErrors = failOnRuntimeErrors(recipient);
  try {
    await founder.goto('/');
    await founder
      .getByRole('button', { name: 'Create a note', exact: true })
      .click();
    const initial = `Before founder restart ${crypto.randomUUID()}`;
    await founder.getByRole('textbox', { name: 'Note text' }).fill(initial);
    await expect(
      founder.getByText('Saved in this browser', { exact: true }),
    ).toBeVisible();
    await founderContext.close();
    founderContext = await browser
      .browserType()
      .launchPersistentContext(profile, {
        baseURL,
      });
    founder = await founderContext.newPage();
    failOnRuntimeErrors(founder, founderErrors);
    await founder.goto('/');
    await savedNoteButton(founder).click();
    await expect(
      founder.getByRole('textbox', { name: 'Note text' }),
    ).toHaveValue(initial);
    await founder
      .getByRole('button', { name: 'Create 15-minute link', exact: true })
      .click();
    const link = founder.getByRole('textbox', { name: 'Invitation link' });
    await expect(link).toBeVisible();
    await recipient.goto(await link.inputValue());
    await recipient
      .getByRole('button', { name: 'Accept invitation', exact: true })
      .click();
    const recipientEditor = recipient.getByRole('textbox', {
      name: 'Note text',
    });
    await expect(recipientEditor).toHaveValue(initial);
    const beforeClose = `Shared before founder closes ${crypto.randomUUID()}`;
    await founder.getByRole('textbox', { name: 'Note text' }).fill(beforeClose);
    await expect(recipientEditor).toHaveValue(beforeClose);
    await expect(
      founder.getByText('Saved in this browser', { exact: true }),
    ).toBeVisible();
    await founderContext.close();
    const offlineEdit = `While founder was closed ${crypto.randomUUID()}`;
    await recipientEditor.fill(offlineEdit);
    await expect(
      recipient.getByText('Saved in this browser', { exact: true }),
    ).toBeVisible();
    founderContext = await browser
      .browserType()
      .launchPersistentContext(profile, {
        baseURL,
      });
    founder = await founderContext.newPage();
    failOnRuntimeErrors(founder, founderErrors);
    await founder.goto('/');
    await savedNoteButton(founder).click();
    const restoredEditor = founder.getByRole('textbox', { name: 'Note text' });
    await expect(restoredEditor).toHaveValue(offlineEdit);
    const resumedEdit = `Resumed founder ${crypto.randomUUID()}`;
    await restoredEditor.fill(resumedEdit);
    await expect(recipientEditor).toHaveValue(resumedEdit);
    const returnedEdit = `Still collaborating ${crypto.randomUUID()}`;
    await recipientEditor.fill(returnedEdit);
    await expect(restoredEditor).toHaveValue(returnedEdit);
    expect(founderErrors).toEqual([]);
    expect(recipientErrors).toEqual([]);
  } finally {
    await recipientContext.close();
    await founderContext.close();
    await rm(profile, { recursive: true, force: true });
  }
});

test('deployed reader invitation receives edits and remains read-only after a browser restart', async ({
  browser,
}) => {
  const founderContext = await browser.newContext();
  const profile = await mkdtemp(join(tmpdir(), 'peerborne-note-reader-'));
  let recipientContext = await browser
    .browserType()
    .launchPersistentContext(profile);
  const founder = await founderContext.newPage();
  let recipient = await recipientContext.newPage();
  const founderErrors = failOnRuntimeErrors(founder);
  const recipientErrors = failOnRuntimeErrors(recipient);

  try {
    const shared = await createSharedNote(founder, 'Reader');
    await recipient.goto(shared.invitationUrl);
    await expect.poll(() => new URL(recipient.url()).hash).toBe('');
    await expect(
      recipient.getByText('Read only', { exact: true }),
    ).toBeVisible();
    await recipient.getByRole('button', { name: 'Accept invitation' }).click();
    const recipientEditor = recipient.getByRole('textbox', {
      name: 'Note text',
    });
    await expect(recipientEditor).toHaveValue(shared.initial);
    await expect(recipientEditor).not.toBeEditable();

    const laterEdit = `Founder update ${crypto.randomUUID()}`;
    await shared.editor.fill(laterEdit);
    await expect(
      founder.getByText('Saved in this browser', { exact: true }),
    ).toBeVisible();
    await expect(recipientEditor).toHaveValue(laterEdit);
    await expect(
      recipient.getByText('Saved in this browser', { exact: true }),
    ).toBeVisible();
    await recipientContext.close();
    const offlineEdit = `While reader was closed ${crypto.randomUUID()}`;
    await shared.editor.fill(offlineEdit);
    await expect(
      founder.getByText('Saved in this browser', { exact: true }),
    ).toBeVisible();
    recipientContext = await browser
      .browserType()
      .launchPersistentContext(profile);
    recipient = await recipientContext.newPage();
    failOnRuntimeErrors(recipient, recipientErrors);
    await recipient.goto(new URL(shared.invitationUrl).origin);
    await savedNoteButton(recipient).click();
    await expect(
      recipient.getByRole('textbox', { name: 'Note text' }),
    ).toHaveValue(offlineEdit);
    await expect(
      recipient.getByRole('textbox', { name: 'Note text' }),
    ).not.toBeEditable();
    await expect(
      recipient.getByRole('button', {
        name: 'Create 15-minute link',
        exact: true,
      }),
    ).toHaveCount(0);

    const resumedEdit = `After reader reopened ${crypto.randomUUID()}`;
    await shared.editor.fill(resumedEdit);
    await expect(
      recipient.getByRole('textbox', { name: 'Note text' }),
    ).toHaveValue(resumedEdit);

    expect(founderErrors, 'founder runtime errors').toEqual([]);
    expect(recipientErrors, 'recipient runtime errors').toEqual([]);
  } finally {
    await recipientContext.close();
    await rm(profile, { recursive: true, force: true });
    await founderContext.close();
  }
});

async function delayScheduledRenders(context: BrowserContext) {
  await context.addInitScript(() => {
    const NativeMessageChannel = MessageChannel;
    window.MessageChannel = class extends NativeMessageChannel {
      constructor() {
        super();
        for (const port of [this.port1, this.port2]) {
          const post = port.postMessage;
          port.postMessage = (...args: unknown[]) => {
            const delay = Number(Reflect.get(window, 'renderDelayMs') ?? 0);
            const send = () => Reflect.apply(post, port, args);
            if (delay > 0 && args[0] === null) setTimeout(send, delay);
            else send();
          };
        }
      }
    };
  });
}

async function typeWhileTheOtherEditorSaves(
  browser: Browser,
  founderRenderDelayMs: number,
) {
  const founderContext = await browser.newContext();
  const recipientContext = await browser.newContext();
  if (founderRenderDelayMs > 0) await delayScheduledRenders(founderContext);
  const founder = await founderContext.newPage();
  const recipient = await recipientContext.newPage();
  const founderErrors = failOnRuntimeErrors(founder);
  const recipientErrors = failOnRuntimeErrors(recipient);
  try {
    const shared = await createSharedNote(founder, 'Editor');
    await recipient.goto(shared.invitationUrl);
    await recipient.getByRole('button', { name: 'Accept invitation' }).click();
    const recipientEditor = recipient.getByRole('textbox', {
      name: 'Note text',
    });
    await expect(recipientEditor).toHaveValue(shared.initial);
    await expect(
      recipient.getByText('Connected · 1 peer online', { exact: true }),
    ).toBeVisible();

    await shared.editor.click();
    await shared.editor.evaluate((element: HTMLTextAreaElement) =>
      element.setSelectionRange(0, 0),
    );
    await recipientEditor.click();
    await recipientEditor.evaluate((element: HTMLTextAreaElement) =>
      element.setSelectionRange(element.value.length, element.value.length),
    );
    if (founderRenderDelayMs > 0)
      await founder.evaluate(
        (delay) => Reflect.set(window, 'renderDelayMs', delay),
        founderRenderDelayMs,
      );
    const founderText = 'a'.repeat(40);
    const recipientText = ` Remote ${crypto.randomUUID()}`;
    const founderTyping = shared.editor.pressSequentially(founderText, {
      delay: 150,
    });
    await recipient.waitForTimeout(300);
    await recipientEditor.pressSequentially(recipientText, { delay: 20 });
    await expect(
      recipient.getByText('Saved in this browser', { exact: true }),
    ).toBeVisible();
    await founderTyping;

    const merged = `${founderText}${shared.initial}${recipientText}`;
    await expect(shared.editor).toHaveValue(merged);
    await expect(recipientEditor).toHaveValue(merged);
    await expect(
      founder.getByText('Saved in this browser', { exact: true }),
    ).toBeVisible();
    expect(founderErrors, 'founder runtime errors').toEqual([]);
    expect(recipientErrors, 'recipient runtime errors').toEqual([]);
  } finally {
    await recipientContext.close();
    await founderContext.close();
  }
}

test('deployed editors keep both edits when one types while the other saves', async ({
  browser,
}) => {
  await typeWhileTheOtherEditorSaves(browser, 0);
});

test('deployed editors keep both edits when one types before a remote edit is drawn', async ({
  browser,
}) => {
  await typeWhileTheOtherEditorSaves(browser, 400);
});

test('deployed founder removes a collaborator whose tab closed while accepting, then invites again', async ({
  browser,
}) => {
  const founderContext = await browser.newContext();
  const profile = await mkdtemp(join(tmpdir(), 'peerborne-note-interrupted-'));
  let recipientContext = await browser
    .browserType()
    .launchPersistentContext(profile);
  const founder = await founderContext.newPage();
  const founderErrors = failOnRuntimeErrors(founder);
  try {
    const shared = await createSharedNote(founder, 'Editor');
    let recipient = await recipientContext.newPage();
    let noteWriteStarted!: () => void;
    const noteWrite = new Promise<void>((resolve) => {
      noteWriteStarted = resolve;
    });
    await recipient.exposeFunction('peerborneNoteWriteStarted', () =>
      noteWriteStarted(),
    );
    await recipient.addInitScript(() => {
      const original = IDBObjectStore.prototype.put;
      IDBObjectStore.prototype.put = function (
        ...args: Parameters<IDBObjectStore['put']>
      ) {
        if (this.name === 'documents') {
          void (
            window as unknown as { peerborneNoteWriteStarted(): Promise<void> }
          ).peerborneNoteWriteStarted();
          this.transaction.abort();
          throw new DOMException('The tab is closing', 'AbortError');
        }
        return Reflect.apply(original, this, args);
      };
    });
    await recipient.goto(shared.invitationUrl);
    await recipient.getByRole('button', { name: 'Accept invitation' }).click();
    await noteWrite;
    await recipientContext.close();

    await expect(founder.getByText('Can edit', { exact: true })).toBeVisible();
    await expect(
      founder.getByRole('button', { name: 'Remove collaborator', exact: true }),
    ).toBeVisible();

    recipientContext = await browser
      .browserType()
      .launchPersistentContext(profile);
    recipient = await recipientContext.newPage();
    const recipientErrors = failOnRuntimeErrors(recipient);
    await recipient.goto(new URL(shared.invitationUrl).origin);
    await expect(recipient.getByRole('status')).toContainText(
      'interrupted before its note was saved here',
    );
    await expect(
      savedNoteButton(recipient),
    ).toHaveCount(0);
    await recipient.goto('about:blank');
    await recipient.goto(shared.invitationUrl);
    await recipient.getByRole('button', { name: 'Accept invitation' }).click();
    await expect(recipient.getByRole('alert')).toContainText(
      'already accepted this invitation',
    );

    await founder.reload();
    await savedNoteButton(founder).click();
    await expect(
      founder.getByRole('textbox', { name: 'Note text' }),
    ).toHaveValue(shared.initial);
    await expect(
      founder.getByRole('button', { name: 'Create 15-minute link' }),
    ).toHaveCount(0);
    await founder
      .getByRole('button', { name: 'Remove collaborator', exact: true })
      .click();
    await founder
      .getByRole('button', { name: 'Confirm removal', exact: true })
      .click();
    await founder
      .getByRole('button', { name: 'Create 15-minute link', exact: true })
      .click();
    const link = founder.getByRole('textbox', { name: 'Invitation link' });
    await expect(link).toBeVisible();

    await recipient.goto('about:blank');
    await recipient.goto(await link.inputValue());
    await recipient.getByRole('button', { name: 'Accept invitation' }).click();
    const recipientEditor = recipient.getByRole('textbox', {
      name: 'Note text',
    });
    await expect(recipientEditor).toHaveValue(shared.initial);
    await expect(
      founder.getByRole('button', { name: 'Remove collaborator', exact: true }),
    ).toBeVisible();
    const rejoinedEdit = `Rejoined ${crypto.randomUUID()}`;
    await recipientEditor.fill(rejoinedEdit);
    await expect(
      founder.getByRole('textbox', { name: 'Note text' }),
    ).toHaveValue(rejoinedEdit);
    await recipient.reload();
    await expect(
      savedNoteButton(recipient),
    ).toBeVisible();
    await expect(recipient.getByRole('status')).toHaveCount(0);
    expect(founderErrors, 'founder runtime errors').toEqual([]);
    expect(recipientErrors, 'recipient runtime errors').toEqual([]);
  } finally {
    await recipientContext.close();
    await rm(profile, { recursive: true, force: true });
    await founderContext.close();
  }
});

test('recovers when the first relay WebSocket never opens, then shares a fresh edit', async ({
  browser,
}) => {
  test.skip(
    process.env.PEERBORNE_NOTE_LIVE_FAULTS !== '1',
    'Opt in to live transport fault injection',
  );
  const founderContext = await browser.newContext();
  const recipientContext = await browser.newContext();
  await founderContext.addInitScript(
    (relayHostname) => {
      const NativeWebSocket = window.WebSocket;
      let injected = false;
      class PendingWebSocket extends EventTarget {
        binaryType = 'arraybuffer';
        readyState: number = NativeWebSocket.CONNECTING;
        close() {
          this.readyState = NativeWebSocket.CLOSED;
          this.dispatchEvent(new CloseEvent('close'));
        }
      }
      window.WebSocket = new Proxy(NativeWebSocket, {
        construct(target, args) {
          if (
            !injected &&
            new URL(String(args[0])).hostname === relayHostname
          ) {
            injected = true;
            return new PendingWebSocket();
          }
          return Reflect.construct(target, args);
        },
      });
    },
    new URL(
      process.env.PEERBORNE_NOTE_RELAY_CONNECT_SOURCE ??
        'wss://relay.peerborne.io',
    ).hostname,
  );
  const founder = await founderContext.newPage();
  const recipient = await recipientContext.newPage();
  const founderErrors = failOnRuntimeErrors(founder);
  const recipientErrors = failOnRuntimeErrors(recipient);
  let observedRetry = false;
  founder.on('console', (message) => {
    if (
      message.type() === 'info' &&
      message.text().startsWith('Peerborne Note relay retry')
    )
      observedRetry = true;
  });
  try {
    const shared = await createSharedNote(founder, 'Editor');
    expect(observedRetry).toBe(true);
    await recipient.goto(shared.invitationUrl);
    await recipient.getByRole('button', { name: 'Accept invitation' }).click();
    const editor = recipient.getByRole('textbox', { name: 'Note text' });
    await expect(editor).toHaveValue(shared.initial);
    const next = `Recovered ${crypto.randomUUID()}`;
    await editor.fill(next);
    await expect(shared.editor).toHaveValue(next);
    expect(founderErrors).toEqual([]);
    expect(recipientErrors).toEqual([]);
  } finally {
    await recipientContext.close();
    await founderContext.close();
  }
});
