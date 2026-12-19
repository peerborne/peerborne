import type {
  GroupDocumentEncryptionMaterial,
  GroupSecurityDocumentContext,
} from './group-security-coordinator.js';
import {
  GroupDocumentOperationBudget,
  GroupDocumentOperationError,
} from './group-document-operation.js';
import { bytesToHex } from './internal/hex.js';
import { equalBytes } from './internal/bytes.js';
import {
  decodeDocumentContent,
  decodeEncryptedDocumentContent,
  decodeSignedDocumentContent,
  documentContextsMatch,
} from './document-security-wire.js';
import {
  AdmittedFrame,
  HELD_FRAME_TTL_MS,
  HeldDocumentFrame,
  HeldFrame,
  HeldFrames,
  MAX_HELD_BYTES,
  MAX_HELD_BYTES_PER_AUTHOR,
  MAX_HELD_FRAMES,
  MAX_HELD_FRAMES_PER_AUTHOR,
  MAX_RETAINED_BYTES,
  MAX_RETAINED_FRAMES_PER_AUTHOR,
  MAX_RETAINED_PROCESS_BYTES,
  OwnFrame,
  Receipt,
  RESEALED_FRAME_OVERHEAD,
  RetainedContextState,
  RetainedFrame,
  WaitingFrame,
  dependencyReady,
} from './coordinated-document-types.js';

/** Received frames and ciphertext bytes waiting for their turn; each frame is charged. */
export class ReceivedFrameBudget {
  private frames = 0;
  private bytes = 0;

  constructor(
    readonly maxFrames: number,
    readonly maxBytes: number,
  ) {}

  get usage(): Readonly<{ frames: number; bytes: number }> {
    return { frames: this.frames, bytes: this.bytes };
  }

  reserve(bytes: number): () => void {
    if (this.frames >= this.maxFrames || bytes > this.maxBytes - this.bytes)
      throw new GroupDocumentOperationError('capacity-exceeded');
    this.frames++;
    this.bytes += bytes;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.frames--;
      this.bytes -= bytes;
    };
  }
}

export const SENDER_FRAMES = 16 * 1024 + 4096;
export const SENDER_BYTES = 40 * 1024 * 1024;
export const DOCUMENT_FRAMES = 48 * 1024;
export const DOCUMENT_BYTES = 96 * 1024 * 1024;

export const aggregateInbound = new ReceivedFrameBudget(
  128 * 1024,
  192 * 1024 * 1024,
);

const aggregateHeld = new GroupDocumentOperationBudget(
  1024,
  64 * 1024 * 1024,
);
const aggregateHeldAuthors = new Map<string, GroupDocumentOperationBudget>();
const heldDocuments = new Set<HeldFrames>();
let retainedProcessBytes = 0;

export function reserveSender(
  senders: Map<string, ReceivedFrameBudget>,
  sender: string,
  bytes: number,
  frames: number,
  maxBytes: number,
): () => void {
  const budget =
    senders.get(sender) ?? new ReceivedFrameBudget(frames, maxBytes);
  senders.set(sender, budget);
  const forget = () => {
    if (budget.usage.frames === 0 && senders.get(sender) === budget)
      senders.delete(sender);
  };
  let release: () => void;
  try {
    release = budget.reserve(bytes);
  } catch (error) {
    forget();
    throw error;
  }
  return () => {
    release();
    forget();
  };
}

function heavier(
  usage: { frames: number; bytes: number },
  than: { frames: number; bytes: number },
  frames: number,
  bytes: number,
): boolean {
  const share = Math.max(usage.frames / frames, usage.bytes / bytes),
    other = Math.max(than.frames / frames, than.bytes / bytes);
  return share > other || (share === other && usage.bytes > than.bytes);
}

function farthestHeld(
  frames: readonly HeldFrame[],
  author: string,
  skip: ReadonlySet<HeldFrame>,
): HeldFrame | undefined {
  let farthest: HeldFrame | undefined;
  for (const entry of frames)
    if (
      entry.author === author &&
      !skip.has(entry) &&
      (!farthest || entry.sequence > farthest.sequence)
    )
      farthest = entry;
  return farthest;
}

function reserveHeld(
  author: string,
  bytes: number,
): (() => void) | 'author' | 'shared' {
  const budget =
    aggregateHeldAuthors.get(author) ??
    new GroupDocumentOperationBudget(
      aggregateHeld.maxOperations / 4,
      aggregateHeld.maxBytes / 4,
    );
  aggregateHeldAuthors.set(author, budget);
  const forget = () => {
    if (
      budget.usage.operations === 0 &&
      aggregateHeldAuthors.get(author) === budget
    )
      aggregateHeldAuthors.delete(author);
  };
  let releaseAuthor: () => void;
  try {
    releaseAuthor = budget.reserve(bytes);
  } catch {
    forget();
    return 'author';
  }
  let releaseShared: () => void;
  try {
    releaseShared = aggregateHeld.reserve(bytes);
  } catch {
    releaseAuthor();
    forget();
    return 'shared';
  }
  return () => {
    releaseShared();
    releaseAuthor();
    forget();
  };
}

export interface FrameAdmissionDeps {
  getDocumentContext(): GroupSecurityDocumentContext;
  getLocalMemberHex(): string;
  getFrameKey(): Promise<{
    material: GroupDocumentEncryptionMaterial;
    aad: Uint8Array;
  }>;
  getReceiptsState(): {
    receipts: Map<string, Receipt>;
    receiptsAt(context: GroupSecurityDocumentContext): Map<string, Receipt>;
  };
}

export class CoordinatedFrameBuffers {
  readonly inbound = new ReceivedFrameBudget(DOCUMENT_FRAMES, DOCUMENT_BYTES);
  readonly senders = new Map<string, ReceivedFrameBudget>();
  readonly admittedFrames = new Map<string, WaitingFrame>();
  held?: HeldFrames;
  heldVersion = 0;
  retained?: RetainedContextState;
  undecidedPublications = 0;
  ownFramesPending = 0;
  appliedFrames = 0;
  heldAdded = 0;
  heldApplied = 0;
  gapsClosed = 0;

  private heldTimer?: ReturnType<typeof setTimeout>;

  get heldGeneration(): number {
    return this.heldAdded;
  }

  get heldProgress(): number {
    return this.heldApplied + this.gapsClosed;
  }

  hasHeldFrames(): boolean {
    return (this.held?.frames.length ?? 0) > 0;
  }

  hasReceivedBacklog(): boolean {
    return this.inbound.usage.frames > 0;
  }

  ownFramesWaiting(localMemberHex: string): boolean {
    if (this.undecidedPublications > 0 || this.ownFramesPending > 0)
      return true;
    return (
      this.held?.frames.some((entry) => entry.author === localMemberHex) ??
      false
    );
  }

  noteRemoteFrameApplied(author: string): void {
    if (this.held?.frames.some((entry) => entry.author === author))
      this.gapsClosed++;
  }

  reserveReceived(
    bytes: number,
    sender: string | undefined,
  ): Array<() => void> {
    const releases: Array<() => void> = [];
    try {
      releases.push(aggregateInbound.reserve(bytes));
      releases.push(this.inbound.reserve(bytes));
      releases.push(
        reserveSender(
          this.senders,
          sender ?? '',
          bytes,
          SENDER_FRAMES,
          SENDER_BYTES,
        ),
      );
    } catch (error) {
      for (const release of releases.reverse()) release();
      throw error;
    }
    return releases;
  }

  reserveFrameCharge(
    bytes: number,
    sender: string | undefined,
  ): Array<() => void> {
    const releases: Array<() => void> = [];
    try {
      releases.push(aggregateInbound.reserve(bytes));
      releases.push(this.inbound.reserve(bytes));
      if (sender !== undefined)
        releases.push(
          reserveSender(
            this.senders,
            sender,
            bytes,
            SENDER_FRAMES,
            SENDER_BYTES,
          ),
        );
    } catch (error) {
      for (const release of releases.reverse()) release();
      throw error;
    }
    return releases;
  }

  reserveRetryFrames(frames: readonly AdmittedFrame[]): {
    fitting: number;
    release: () => void;
  } {
    const releases: Array<() => void> = [];
    const release = () => {
      for (const value of releases.splice(0).reverse()) value();
    };
    let fitting = 0;
    for (const value of frames) {
      let shared: (() => void) | undefined;
      try {
        shared = aggregateInbound.reserve(2 * value.frame.length);
        releases.push(this.inbound.reserve(2 * value.frame.length), shared);
      } catch {
        shared?.();
        break;
      }
      fitting++;
    }
    return { fitting, release };
  }

  async admitFrames(
    frames: readonly Uint8Array[],
    releaser: (index: number) => () => void,
    recharge: (index: number) => boolean,
    deps: FrameAdmissionDeps,
  ): Promise<AdmittedFrame[]> {
    let undecided = true;
    this.undecidedPublications++;
    const own = new Set<number>();
    const decide = (local: boolean) => {
      if (!undecided) return;
      undecided = false;
      this.undecidedPublications--;
      if (!local) return;
      for (let index = 0; index < frames.length; index++) own.add(index);
      this.ownFramesPending += frames.length;
    };
    const settle = (index: number) => {
      if (own.delete(index)) this.ownFramesPending--;
    };
    try {
      return await this.admitPublication(
        frames,
        releaser,
        recharge,
        decide,
        settle,
        deps,
      );
    } catch (error) {
      decide(false);
      for (const index of [...own]) settle(index);
      throw error;
    }
  }

  private async admitPublication(
    frames: readonly Uint8Array[],
    releaser: (index: number) => () => void,
    recharge: (index: number) => boolean,
    decide: (local: boolean) => void,
    settle: (index: number) => void,
    deps: FrameAdmissionDeps,
  ): Promise<AdmittedFrame[]> {
    const context = deps.getDocumentContext();
    const delivered = this.deliveryCheck(context, deps.getReceiptsState);
    const key = await deps.getFrameKey();
    const decoded: Array<{
      plaintext: Uint8Array;
      author: string;
      sequence: number;
      hash: Uint8Array;
      id: string;
      released: boolean;
    }> = [];
    const covered = (value: (typeof decoded)[number]) =>
      delivered(value) || this.admittedFrames.has(value.id);
    for (const [index, frame] of frames.entries()) {
      const envelope = decodeEncryptedDocumentContent(frame);
      if (!equalBytes(envelope.epochTag, key.material.epochTag))
        throw new Error('Document epoch is unavailable');
      let plaintext: Uint8Array;
      try {
        plaintext = new Uint8Array(
          await crypto.subtle.decrypt(
            {
              name: 'AES-GCM',
              iv: envelope.nonce as Uint8Array<ArrayBuffer>,
              additionalData: key.aad as Uint8Array<ArrayBuffer>,
            },
            key.material.key,
            envelope.ciphertext as Uint8Array<ArrayBuffer>,
          ),
        );
      } catch {
        throw new Error(
          'Document frame does not decrypt under the current epoch',
        );
      }
      const { unsigned } = decodeSignedDocumentContent(plaintext);
      const content = decodeDocumentContent(unsigned);
      const author = bytesToHex(content.memberId);
      if (index === 0) decide(author === deps.getLocalMemberHex());
      if (
        index !== 0 &&
        (author !== decoded[0].author ||
          content.sequence !== decoded[0].sequence + index)
      )
        throw new Error(
          'Document publication frames must be one author’s consecutive sequences',
        );
      const hash = new Uint8Array(
        await crypto.subtle.digest(
          'SHA-256',
          unsigned as Uint8Array<ArrayBuffer>,
        ),
      );
      const value = {
        plaintext,
        author,
        sequence: content.sequence,
        hash,
        id: `${author}:${content.sequence}:${bytesToHex(hash)}`,
        released: false,
      };
      if (covered(value)) {
        releaser(index)();
        value.released = true;
      }
      decoded.push(value);
    }
    const admitted: AdmittedFrame[] = [];
    const observe = this.copyObserver(context);
    for (const [index, value] of decoded.entries()) {
      const release = releaser(index);
      const waiting = this.admittedFrames.get(value.id);
      if (waiting || delivered(value)) {
        if (waiting) waiting.copied = true;
        else observe(value.author, value.sequence, frames[index]);
        release();
        settle(index);
        continue;
      }
      if (value.released && !recharge(index)) {
        settle(index);
        continue;
      }
      const entry: WaitingFrame = { copied: false };
      this.admittedFrames.set(value.id, entry);
      let done = false;
      admitted.push({
        frame: frames[index],
        plaintext: value.plaintext,
        context,
        aad: key.aad,
        author: value.author,
        sequence: value.sequence,
        hash: value.hash,
        release: (processed) => {
          if (done) return false;
          done = true;
          release();
          settle(index);
          if (this.admittedFrames.get(value.id) === entry)
            this.admittedFrames.delete(value.id);
          return !processed && entry.copied;
        },
      });
    }
    return admitted;
  }

  deliveryCheck(
    context: GroupSecurityDocumentContext,
    getReceiptsState: () => {
      receipts: Map<string, Receipt>;
      receiptsAt(context: GroupSecurityDocumentContext): Map<string, Receipt>;
    },
  ): (value: {
    author: string;
    sequence: number;
    hash: Uint8Array;
  }) => boolean {
    let receiptsSource: Map<string, Receipt> | undefined,
      receipts: ReadonlyMap<string, Receipt> = new Map(),
      heldVersion = -1,
      held = new Set<string>();
    return ({ author, sequence, hash }) => {
      const state = getReceiptsState();
      if (receiptsSource !== state.receipts) {
        receiptsSource = state.receipts;
        receipts = state.receiptsAt(context);
      }
      if (heldVersion !== this.heldVersion) {
        heldVersion = this.heldVersion;
        held = new Set();
        if (this.held && documentContextsMatch(this.held.context, context))
          for (const entry of this.held.frames)
            held.add(
              `${entry.author}:${entry.sequence}:${bytesToHex(entry.hash)}`,
            );
      }
      const accepted = receipts.get(author);
      const last = accepted?.sequence ?? 0;
      return (
        sequence < last ||
        (sequence === last && equalBytes(hash, accepted!.hash)) ||
        held.has(`${author}:${sequence}:${bytesToHex(hash)}`)
      );
    };
  }

  hold(
    frame: Uint8Array,
    pending: HeldDocumentFrame,
    assertUsable: () => void,
  ): void {
    assertUsable();
    if (
      !this.held ||
      !documentContextsMatch(this.held.context, pending.context)
    ) {
      this.clearHeld();
      const held: HeldFrames = {
        context: pending.context,
        frames: [],
        bytes: 0,
        remove: (entry) => this.removeHeld(held, entry),
      };
      this.held = held;
      this.heldVersion++;
    }
    const held = this.held;
    this.expireHeld(held);
    const same = held.frames.find(
      (entry) =>
        entry.author === pending.author && entry.sequence === pending.sequence,
    );
    if (same) {
      if (!equalBytes(same.hash, pending.hash))
        throw new Error('Document author equivocated');
      same.reason = pending.reason;
      same.ready = pending.ready;
      same.attemptedAt = this.appliedFrames;
      return;
    }
    const length = frame.length;
    const victims = new Set<HeldFrame>();
    const refuse = () =>
      new Error('Document frames waiting for predecessors exceed their bound');
    const local = (author: string) => {
      let frames = author === pending.author ? 1 : 0,
        bytes = author === pending.author ? length : 0;
      for (const entry of held.frames)
        if (entry.author === author && !victims.has(entry)) {
          frames++;
          bytes += entry.frame.length;
        }
      return { frames, bytes };
    };
    const ownFarther = () => {
      const farthest = farthestHeld(held.frames, pending.author, victims);
      return farthest && farthest.sequence > pending.sequence
        ? farthest
        : undefined;
    };
    const take = (entry: HeldFrame | undefined) => {
      if (!entry) throw refuse();
      victims.add(entry);
    };
    const freed = (author?: string) => {
      let frames = 0,
        bytes = 0;
      for (const entry of victims)
        if (author === undefined || entry.author === author) {
          frames++;
          bytes += entry.frame.length;
        }
      return { frames, bytes };
    };
    for (
      let own = local(pending.author);
      own.frames > MAX_HELD_FRAMES_PER_AUTHOR ||
      own.bytes > MAX_HELD_BYTES_PER_AUTHOR;
      own = local(pending.author)
    )
      take(ownFarther());
    for (;;) {
      const removed = freed();
      if (
        held.frames.length - removed.frames < MAX_HELD_FRAMES &&
        held.bytes - removed.bytes + length <= MAX_HELD_BYTES
      )
        break;
      let author = pending.author,
        most = local(pending.author);
      for (const entry of held.frames) {
        if (victims.has(entry)) continue;
        const usage = local(entry.author);
        if (
          heavier(
            usage,
            most,
            MAX_HELD_FRAMES_PER_AUTHOR,
            MAX_HELD_BYTES_PER_AUTHOR,
          )
        ) {
          most = usage;
          author = entry.author;
        }
      }
      take(
        author === pending.author
          ? ownFarther()
          : farthestHeld(held.frames, author, victims),
      );
    }
    const authorFrames = aggregateHeld.maxOperations / 4,
      authorBytes = aggregateHeld.maxBytes / 4;
    const processUsage = (author: string) => {
      const usage = aggregateHeldAuthors.get(author)?.usage;
      const removed = freed(author);
      return {
        frames:
          (usage?.operations ?? 0) -
          removed.frames +
          (author === pending.author ? 1 : 0),
        bytes:
          (usage?.bytes ?? 0) -
          removed.bytes +
          (author === pending.author ? length : 0),
      };
    };
    for (
      let own = processUsage(pending.author);
      own.frames > authorFrames || own.bytes > authorBytes;
      own = processUsage(pending.author)
    )
      take(ownFarther());
    for (;;) {
      const usage = aggregateHeld.usage,
        removed = freed();
      if (
        usage.operations - removed.frames < aggregateHeld.maxOperations &&
        usage.bytes - removed.bytes + length <= aggregateHeld.maxBytes
      )
        break;
      let author = pending.author,
        most = processUsage(pending.author);
      for (const candidate of aggregateHeldAuthors.keys()) {
        const usage = processUsage(candidate);
        if (heavier(usage, most, authorFrames, authorBytes)) {
          most = usage;
          author = candidate;
        }
      }
      if (author === pending.author) {
        take(ownFarther());
        continue;
      }
      let victim: HeldFrame | undefined,
        heaviest = 0;
      for (const document of heldDocuments) {
        let bytes = 0;
        for (const entry of document.frames)
          if (entry.author === author && !victims.has(entry))
            bytes += entry.frame.length;
        if (bytes > heaviest) {
          heaviest = bytes;
          victim = farthestHeld(document.frames, author, victims);
        }
      }
      take(victim);
    }
    for (const entry of victims) entry.holder.remove(entry);
    const release = reserveHeld(pending.author, length);
    if (typeof release !== 'function') throw refuse();
    this.heldVersion++;
    held.frames.push({
      frame,
      author: pending.author,
      sequence: pending.sequence,
      hash: pending.hash,
      heldAt: performance.now(),
      holder: held,
      release,
      reason: pending.reason,
      attemptedAt: this.appliedFrames,
      ready: pending.ready,
    });
    held.bytes += length;
    heldDocuments.add(held);
    this.heldAdded++;
    this.scheduleExpiry();
  }

  removeHeld(held: HeldFrames, entry: HeldFrame): void {
    const index = held.frames.indexOf(entry);
    if (index === -1) return;
    held.frames.splice(index, 1);
    this.heldVersion++;
    held.bytes -= entry.frame.length;
    entry.release();
    if (held.frames.length === 0) heldDocuments.delete(held);
    if (this.held === held) this.scheduleExpiry();
  }

  expireHeld(held: HeldFrames): void {
    const now = performance.now();
    for (const entry of [...held.frames])
      if (!(now - entry.heldAt < HELD_FRAME_TTL_MS))
        this.removeHeld(held, entry);
  }

  scheduleExpiry(): void {
    if (this.heldTimer !== undefined) clearTimeout(this.heldTimer);
    this.heldTimer = undefined;
    const held = this.held;
    if (!held || held.frames.length === 0) return;
    let earliest = Infinity;
    for (const entry of held.frames)
      earliest = Math.min(earliest, entry.heldAt);
    const timer = setTimeout(
      () => {
        if (this.heldTimer !== timer) return;
        this.heldTimer = undefined;
        if (this.held === held) this.expireHeld(held);
        this.scheduleExpiry();
      },
      Math.max(0, earliest + HELD_FRAME_TTL_MS - performance.now()),
    );
    this.heldTimer = timer;
    (timer as { unref?: () => void }).unref?.();
  }

  clearHeld(): void {
    const held = this.held;
    this.held = undefined;
    this.heldVersion++;
    if (held) {
      heldDocuments.delete(held);
      for (const entry of held.frames.splice(0)) entry.release();
      held.bytes = 0;
    }
    if (this.heldTimer !== undefined) clearTimeout(this.heldTimer);
    this.heldTimer = undefined;
  }

  async releaseHeld(
    getDocumentContext: () => GroupSecurityDocumentContext,
    getReceiptsAt: (
      context: GroupSecurityDocumentContext,
    ) => Map<string, Receipt>,
    applyFrame: (frame: Uint8Array) => Promise<Uint8Array>,
  ): Promise<void> {
    for (let progressed = true; progressed; ) {
      progressed = false;
      const held = this.held;
      if (!held || held.frames.length === 0) return;
      if (!documentContextsMatch(held.context, getDocumentContext())) {
        this.clearHeld();
        return;
      }
      const candidates = [...held.frames].sort(
        (a, b) => a.sequence - b.sequence,
      );
      for (const entry of candidates) {
        if (!held.frames.includes(entry)) continue;
        const accepted =
          getReceiptsAt(held.context).get(entry.author)?.sequence ?? 0;
        if (
          entry.sequence > accepted &&
          (entry.reason === 'gap'
            ? entry.sequence !== accepted + 1
            : entry.ready
              ? !dependencyReady(entry.ready)
              : entry.attemptedAt === this.appliedFrames)
        )
          continue;
        let applied = false,
          keep = false;
        try {
          applied = (await applyFrame(entry.frame)).length !== 0;
        } catch (error) {
          if (error instanceof HeldDocumentFrame) {
            entry.reason = error.reason;
            entry.ready = error.ready;
            entry.attemptedAt = this.appliedFrames;
            keep = true;
          } else if (
            error instanceof GroupDocumentOperationError &&
            (error.code === 'capacity-exceeded' || error.code === 'timeout')
          ) {
            entry.attemptedAt = this.appliedFrames;
            keep = true;
          }
        }
        if (this.held !== held) return;
        if (keep) continue;
        this.removeHeld(held, entry);
        if (applied) {
          this.appliedFrames++;
          this.heldApplied++;
          progressed = true;
        }
      }
    }
    if (this.held) this.expireHeld(this.held);
  }

  retain(
    context: GroupSecurityDocumentContext,
    author: string,
    value: Omit<RetainedFrame, 'order' | 'observedAt'>,
  ): void {
    if (
      !this.retained ||
      !documentContextsMatch(this.retained.context, context)
    ) {
      this.dropRetained();
      this.retained = { context, authors: new Map(), bytes: 0, order: 0 };
    }
    const retained = this.retained;
    const size = (frame: Pick<RetainedFrame, 'signed' | 'frame'>) =>
      frame.signed.length + frame.frame.length;
    const frames = retained.authors.get(author) ?? [];
    frames.push({ ...value, order: retained.order++, observedAt: Date.now() });
    retained.authors.set(author, frames);
    retained.bytes += size(value);
    retainedProcessBytes += size(value);
    const evict = (owner: string) => {
      const list = retained.authors.get(owner)!;
      const [oldest] = list.splice(0, 1);
      retained.bytes -= size(oldest);
      retainedProcessBytes -= size(oldest);
      if (list.length === 0) retained.authors.delete(owner);
    };
    if (frames.length > MAX_RETAINED_FRAMES_PER_AUTHOR) evict(author);
    while (
      retained.bytes > 0 &&
      (retained.bytes > MAX_RETAINED_BYTES ||
        retainedProcessBytes > MAX_RETAINED_PROCESS_BYTES)
    ) {
      let owner: string | undefined,
        most = -1;
      for (const [id, list] of retained.authors) {
        const bytes = list.reduce((total, frame) => total + size(frame), 0);
        if (bytes > most) [owner, most] = [id, bytes];
      }
      evict(owner!);
    }
  }

  dropRetained(): void {
    retainedProcessBytes -= this.retained?.bytes ?? 0;
    this.retained = undefined;
  }

  retainedSuffix(
    context: GroupSecurityDocumentContext,
    currentContext: GroupSecurityDocumentContext,
    author: string,
    sequence: number,
    hash: Uint8Array,
    head: number,
  ): RetainedFrame[] | undefined {
    const retained = this.retained;
    if (!retained) return undefined;
    if (!documentContextsMatch(retained.context, context)) {
      if (!documentContextsMatch(context, currentContext)) return undefined;
      this.dropRetained();
      return undefined;
    }
    const frames = retained.authors.get(author) ?? [];
    const base = frames.find((frame) => frame.sequence === sequence);
    if (base && !equalBytes(base.hash, hash)) return undefined;
    const suffix = frames.filter((frame) => frame.sequence > sequence);
    if (
      suffix.length !== head - sequence ||
      suffix.some((frame, index) => frame.sequence !== sequence + index + 1)
    )
      return undefined;
    return suffix;
  }

  observeRetained(
    context: GroupSecurityDocumentContext,
    author: string,
    sequence: number,
  ): void {
    if (
      !this.retained ||
      !documentContextsMatch(this.retained.context, context)
    )
      return;
    const entry = this.retained.authors
      .get(author)
      ?.find((frame) => frame.sequence === sequence);
    if (entry) entry.observedAt = Date.now();
  }

  copyObserver(
    context: GroupSecurityDocumentContext,
  ): (author: string, sequence: number, copy: Uint8Array) => void {
    const retained =
      this.retained && documentContextsMatch(this.retained.context, context)
        ? this.retained
        : undefined;
    if (!retained) return () => {};
    const now = Date.now();
    return (author, sequence, copy) => {
      const frames = retained.authors.get(author);
      const entry = frames?.[sequence - frames[0].sequence];
      if (entry?.sequence === sequence && equalBytes(entry.frame, copy))
        entry.observedAt = now;
    };
  }

  retainedOwnFrame(
    context: GroupSecurityDocumentContext,
    localMemberHex: string,
    frame: OwnFrame,
  ): RetainedFrame | undefined {
    if (
      !this.retained ||
      !documentContextsMatch(this.retained.context, context)
    )
      return undefined;
    const frames = this.retained.authors.get(localMemberHex);
    const entry = frames?.[frame.sequence - frames[0].sequence];
    return entry?.sequence === frame.sequence &&
      equalBytes(entry.hash, frame.hash)
      ? entry
      : undefined;
  }

  ownFrameSize(
    context: GroupSecurityDocumentContext,
    localMemberHex: string,
    frame: OwnFrame,
  ): number {
    return (
      this.retainedOwnFrame(context, localMemberHex, frame)?.frame.length ??
      frame.changes.length + RESEALED_FRAME_OVERHEAD
    );
  }

  retainedOwn(
    context: GroupSecurityDocumentContext,
    localMemberHex: string,
    frames: ReadonlyArray<Uint8Array | OwnFrame>,
    now: number,
  ): Array<Uint8Array | OwnFrame> {
    return frames.map((frame) => {
      if (frame instanceof Uint8Array) return frame;
      const entry = this.retainedOwnFrame(context, localMemberHex, frame);
      if (!entry) return frame;
      entry.observedAt = now;
      return entry.frame.slice();
    });
  }

  close(): void {
    this.clearHeld();
    this.dropRetained();
  }
}
