import {
  type Doc,
  type Heads,
  change,
  clone,
  free,
  getCursor,
  getCursorPosition,
  getHeads,
  init,
  merge,
  splice,
  view,
} from '@automerge/automerge';

export interface NoteData {
  body?: string;
}

export interface NoteVersion {
  readonly body: string;
  readonly heads: Heads;
}

export interface TextSelection {
  readonly start: number;
  readonly end: number;
}

export interface RebasedText {
  readonly note: NoteVersion;
  readonly body: string;
  readonly selection?: TextSelection;
}

export interface CarriedText {
  readonly body: string;
  readonly selection?: TextSelection;
}

export interface TextSplice {
  readonly index: number;
  readonly remove: number;
  readonly insert: string;
}

const BODY = ['body'];
const MAX_DIFF_EDITS = 1_000;

function isHighSurrogate(code: number): boolean {
  return code >= 0xd800 && code <= 0xdbff;
}

function isLowSurrogate(code: number): boolean {
  return code >= 0xdc00 && code <= 0xdfff;
}

export function noteBody(document: Doc<NoteData>): string {
  return typeof document.body === 'string' ? document.body : '';
}

export function noteVersion(document: Doc<NoteData>): NoteVersion {
  return { body: noteBody(document), heads: getHeads(document) };
}

export function sameHeads(a: Heads, b: Heads): boolean {
  if (a.length !== b.length) return false;
  const remaining = new Set(a);
  return b.every((head) => remaining.delete(head));
}

interface EditRegion {
  previousStart: number;
  readonly previousEnd: number;
  nextStart: number;
  readonly nextEnd: number;
}

interface EditStep {
  readonly x: number;
  readonly inserted: boolean;
}

function editStep(
  reach: (diagonal: number) => number,
  diagonal: number,
  previousLength: number,
  nextLength: number,
): EditStep | undefined {
  const above = reach(diagonal + 1);
  const left = reach(diagonal - 1);
  const insertX = above >= 0 && above - diagonal <= nextLength ? above : -1;
  const deleteX = left >= 0 && left < previousLength ? left + 1 : -1;
  if (insertX < 0 && deleteX < 0) return undefined;
  return insertX >= deleteX
    ? { x: insertX, inserted: true }
    : { x: deleteX, inserted: false };
}

function editRegions(
  history: readonly Int32Array[],
  previousLength: number,
  nextLength: number,
): EditRegion[] {
  const regions: EditRegion[] = [];
  let x = previousLength;
  let y = nextLength;
  for (let edits = history.length; edits > 0; edits--) {
    const reached = history[edits - 1];
    const diagonal = x - y;
    const step = editStep(
      (other) => (Math.abs(other) < edits ? reached[other + edits - 1] : -1),
      diagonal,
      previousLength,
      nextLength,
    )!;
    const fromX = step.inserted ? step.x : step.x - 1;
    const fromY = fromX - diagonal + (step.inserted ? -1 : 1);
    const region = regions[regions.length - 1];
    if (
      region?.previousStart === step.x &&
      region.nextStart === step.x - diagonal
    ) {
      region.previousStart = fromX;
      region.nextStart = fromY;
    } else {
      regions.push({
        previousStart: fromX,
        previousEnd: step.x,
        nextStart: fromY,
        nextEnd: step.x - diagonal,
      });
    }
    x = fromX;
    y = fromY;
  }
  return regions.reverse();
}

function shortestEdit(
  previous: readonly string[],
  next: readonly string[],
): EditRegion[] | undefined {
  const limit = Math.min(previous.length + next.length, MAX_DIFF_EDITS);
  const center = limit + 1;
  const reach = new Int32Array(2 * limit + 3).fill(-1);
  const history: Int32Array[] = [];
  for (let edits = 0; edits <= limit; edits++) {
    for (let diagonal = -edits; diagonal <= edits; diagonal += 2) {
      const step =
        edits === 0
          ? { x: 0 }
          : editStep(
              (other) => reach[center + other],
              diagonal,
              previous.length,
              next.length,
            );
      if (!step) {
        reach[center + diagonal] = -1;
        continue;
      }
      let x = step.x;
      while (
        x < previous.length &&
        x - diagonal < next.length &&
        previous[x] === next[x - diagonal]
      )
        x++;
      if (x === previous.length && x - diagonal === next.length)
        return editRegions(history, previous.length, next.length);
      reach[center + diagonal] = x;
    }
    history.push(reach.slice(center - edits, center + edits + 1));
  }
  return undefined;
}

function utf16Offsets(codePoints: readonly string[]): number[] {
  const offsets = [0];
  for (const codePoint of codePoints)
    offsets.push(offsets[offsets.length - 1] + codePoint.length);
  return offsets;
}

/**
 * The splices, in ascending order, that turn `previous` into `next` with the
 * fewest inserted and deleted code points, or one splice over the changed
 * range when that would take more than a bounded search.
 */
export function textSplices(previous: string, next: string): TextSplice[] {
  const shorter = Math.min(previous.length, next.length);
  let start = 0;
  while (
    start < shorter &&
    previous.charCodeAt(start) === next.charCodeAt(start)
  )
    start++;
  if (start > 0 && isHighSurrogate(previous.charCodeAt(start - 1))) start--;
  let end = 0;
  while (
    end < shorter - start &&
    previous.charCodeAt(previous.length - 1 - end) ===
      next.charCodeAt(next.length - 1 - end)
  )
    end++;
  if (end > 0 && isLowSurrogate(previous.charCodeAt(previous.length - end)))
    end--;
  const removed = previous.slice(start, previous.length - end);
  const inserted = next.slice(start, next.length - end);
  if (!removed && !inserted) return [];
  const whole = [{ index: start, remove: removed.length, insert: inserted }];
  if (!removed || !inserted) return whole;
  const before = Array.from(removed);
  const after = Array.from(inserted);
  const regions = shortestEdit(before, after);
  if (!regions) return whole;
  const beforeOffsets = utf16Offsets(before);
  const afterOffsets = utf16Offsets(after);
  return regions.map((region) => ({
    index: start + beforeOffsets[region.previousStart],
    remove:
      beforeOffsets[region.previousEnd] - beforeOffsets[region.previousStart],
    insert: inserted.slice(
      afterOffsets[region.nextStart],
      afterOffsets[region.nextEnd],
    ),
  }));
}

export function applyTextEdit(
  draft: NoteData,
  previous: string,
  next: string,
): void {
  if (typeof draft.body !== 'string') {
    draft.body = next;
    return;
  }
  const splices = textSplices(previous, next);
  for (let index = splices.length - 1; index >= 0; index--) {
    const edit = splices[index];
    splice(draft as Doc<NoteData>, BODY, edit.index, edit.remove, edit.insert);
  }
}

function mapPosition(
  from: Doc<NoteData>,
  to: Doc<NoteData>,
  position: number,
): number {
  if (position > 0) {
    const anchor = getCursor(from, BODY, position - 1);
    const left = getCursorPosition(
      to,
      BODY,
      getCursor(from, BODY, position - 1, 'before'),
    );
    if (left < noteBody(to).length && getCursor(to, BODY, left) === anchor)
      return left + 1;
  }
  return getCursorPosition(to, BODY, getCursor(from, BODY, position));
}

function mapSelection(
  from: Doc<NoteData>,
  to: Doc<NoteData>,
  selection: TextSelection,
): TextSelection {
  const start = mapPosition(from, to, selection.start);
  return {
    start,
    end:
      selection.end === selection.start
        ? start
        : Math.max(start, mapPosition(from, to, selection.end)),
  };
}

/**
 * Carry text that was edited from `base` onto the document's current state,
 * as Automerge would merge the edit if it were made at `base`, and move the
 * selection with the characters around it.
 */
export function rebaseText(
  document: Doc<NoteData>,
  base: NoteVersion,
  text: string,
  selection?: TextSelection,
): RebasedText {
  const note = noteVersion(document);
  if (sameHeads(base.heads, note.heads)) return { note, body: text, selection };
  if (text === base.body) {
    return {
      note,
      body: note.body,
      selection:
        selection &&
        mapSelection(view(document, base.heads), document, selection),
    };
  }
  const edited = change(clone(view(document, base.heads)), (draft) =>
    applyTextEdit(draft, base.body, text),
  );
  const editedHeads = getHeads(edited);
  const merged = merge(edited, document);
  try {
    return {
      note,
      body: noteBody(merged),
      selection:
        selection && mapSelection(view(merged, editedHeads), merged, selection),
    };
  } finally {
    free(merged);
  }
}

/**
 * Carry an edit that turned `shown` into `edited` onto `body`, a later
 * version of `shown`, as {@link rebaseText} carries unsaved text, and move the
 * selection with the characters around it.
 */
export function carryEdit(
  shown: string,
  edited: string,
  body: string,
  selection?: TextSelection,
): CarriedText {
  if (shown === body) return { body: edited, selection };
  const original = change(init<NoteData>(), (draft) => {
    draft.body = shown;
  });
  const later = change(clone(original), (draft) =>
    applyTextEdit(draft, shown, body),
  );
  try {
    const carried = rebaseText(later, noteVersion(original), edited, selection);
    return { body: carried.body, selection: carried.selection };
  } finally {
    free(later);
    free(original);
  }
}
