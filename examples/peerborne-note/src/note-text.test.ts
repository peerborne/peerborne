import {
  type Doc,
  change,
  clone,
  from,
  getHeads,
  load,
  merge,
  save,
  splice,
  view,
} from '@automerge/automerge';
import {
  applyTextEdit,
  carryEdit,
  noteVersion,
  rebaseText,
  sameHeads,
  textSplices,
  type NoteData,
  type NoteVersion,
  type TextSplice,
} from './note-text.js';

function edit(
  document: Doc<NoteData>,
  index: number,
  remove: number,
  insert = '',
): Doc<NoteData> {
  return change(document, (draft) =>
    splice(draft as Doc<NoteData>, ['body'], index, remove, insert),
  );
}

function commit(
  document: Doc<NoteData>,
  base: NoteVersion,
  text: string,
): Doc<NoteData> {
  return change(document, (draft) => applyTextEdit(draft, base.body, text));
}

function pair(body: string) {
  const local: Doc<NoteData> = from({ body });
  return { local, remote: clone(local), base: noteVersion(local) };
}

function random(seed: number) {
  return () => {
    seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648;
    return seed / 2_147_483_648;
  };
}

test('keeps a remote edit that arrives while the local text is unsaved', () => {
  const body = 'BASE-LINE-'.repeat(3);
  const { local, remote, base } = pair(body);
  const remoteEdited = edit(remote, body.length, 0, 'REMOTE-EDIT');
  const live = merge(local, remoteEdited);
  const typed = 'a'.repeat(40) + body;

  const rebased = rebaseText(live, base, typed, { start: 40, end: 40 });

  expect(rebased.body).toBe(`${'a'.repeat(40)}${body}REMOTE-EDIT`);
  expect(rebased.selection).toEqual({ start: 40, end: 40 });
  expect(sameHeads(rebased.note.heads, getHeads(live))).toBe(true);
  const committed = commit(live, rebased.note, rebased.body);
  expect(committed.body).toBe(rebased.body);
  expect(merge(remoteEdited, committed).body).toBe(rebased.body);
});

test('the old whole-text diff against the live note would delete the remote edit', () => {
  const body = 'BASE-LINE-'.repeat(3);
  const { local, remote } = pair(body);
  const remoteEdited = edit(remote, body.length, 0, 'REMOTE-EDIT');
  const live = merge(local, remoteEdited);
  const typed = 'a'.repeat(40) + body;

  const replaced = commit(live, noteVersion(live), typed);

  expect(merge(remoteEdited, replaced).body).toBe(typed);
});

test('moves the caret with remote text inserted or deleted before it', () => {
  const { local, remote, base } = pair('hello world');
  const live = merge(local, edit(edit(remote, 0, 0, '>> '), 9, 2));

  expect(live.body).toBe('>> hello rld');
  expect(rebaseText(live, base, base.body, { start: 11, end: 11 })).toEqual({
    note: noteVersion(live),
    body: '>> hello rld',
    selection: { start: 12, end: 12 },
  });
  expect(
    rebaseText(live, base, base.body, { start: 6, end: 11 }).selection,
  ).toEqual({ start: 9, end: 12 });
});

test('keeps the caret after local typing when remote text lands at the same place', () => {
  const { local, remote, base } = pair('ab');
  const live = merge(local, edit(remote, 1, 0, 'REMOTE'));

  const rebased = rebaseText(live, base, 'axyzb', { start: 4, end: 4 });

  expect(rebased.body.replace('xyz', '')).toBe('aREMOTEb');
  expect(rebased.body.slice(0, rebased.selection!.start)).toMatch(/xyz$/u);
});

test('places the caret where deleted text used to be', () => {
  const { local, remote, base } = pair('abcdef');
  const live = merge(local, edit(remote, 1, 4));

  expect(rebaseText(live, base, base.body, { start: 3, end: 3 })).toMatchObject(
    {
      body: 'af',
      selection: { start: 1, end: 1 },
    },
  );
  expect(rebaseText(live, base, 'abcdefX', { start: 7, end: 7 })).toMatchObject(
    { body: 'afX', selection: { start: 3, end: 3 } },
  );
});

test('replacing the whole text keeps text appended remotely at the same time', () => {
  const { local, remote, base } = pair('draft');
  const live = merge(local, edit(remote, 5, 0, ' and more'));

  expect(rebaseText(live, base, 'final', { start: 5, end: 5 })).toMatchObject({
    body: 'final and more',
    selection: { start: 5, end: 5 },
  });
});

test('returns unsaved text unchanged when the note has not moved', () => {
  const { local, base } = pair('unchanged');

  expect(rebaseText(local, base, 'unchanged!', { start: 10, end: 10 })).toEqual(
    {
      note: base,
      body: 'unchanged!',
      selection: { start: 10, end: 10 },
    },
  );
});

test('compares heads as sets', () => {
  expect(sameHeads(['a', 'b'], ['b', 'a'])).toBe(true);
  expect(sameHeads(['a', 'a'], ['a', 'b'])).toBe(false);
  expect(sameHeads(['a'], ['a', 'b'])).toBe(false);
});

test('concurrent random edits converge and keep both sides inserted text', () => {
  const next = random(17);
  for (let round = 0; round < 200; round++) {
    const initial = Array.from({ length: Math.floor(next() * 12) }, () =>
      String.fromCharCode(97 + Math.floor(next() * 3)),
    ).join('');
    const { local, remote, base } = pair(initial);
    const localIndex = Math.floor(next() * (initial.length + 1));
    const localRemove = Math.floor(next() * (initial.length - localIndex + 1));
    const localInsert = `<L${round}>`;
    const typed =
      initial.slice(0, localIndex) +
      localInsert +
      initial.slice(localIndex + localRemove);
    const remoteIndex = Math.floor(next() * (initial.length + 1));
    const remoteInsert = `<R${round}>`;
    const remoteEdited = edit(
      remote,
      remoteIndex,
      Math.floor(next() * (initial.length - remoteIndex + 1)),
      remoteInsert,
    );
    const caret = localIndex + localInsert.length;

    const live = merge(local, remoteEdited);
    const rebased = rebaseText(live, base, typed, {
      start: caret,
      end: caret,
    });
    const committed = commit(live, rebased.note, rebased.body);

    const typedAtBase = change(clone(view(live, base.heads)), (draft) =>
      applyTextEdit(draft, initial, typed),
    );
    const automergeMerge = load<NoteData>(
      save(merge(typedAtBase, clone(remoteEdited))),
    ).body!;
    expect(automergeMerge).toContain(localInsert);
    expect(rebased.body.replace(localInsert, '')).toBe(
      automergeMerge.replace(localInsert, ''),
    );
    expect(rebased.body).toContain(localInsert);
    expect(rebased.body).toContain(remoteInsert);
    expect(
      rebased.body.slice(0, rebased.selection!.start).endsWith(localInsert),
    ).toBe(true);
    expect(merge(remoteEdited, committed).body).toBe(rebased.body);
  }
});

function applySplices(text: string, splices: readonly TextSplice[]): string {
  let result = text;
  for (const splice of [...splices].reverse())
    result =
      result.slice(0, splice.index) +
      splice.insert +
      result.slice(splice.index + splice.remove);
  return result;
}

function codePoints(text: string): number {
  return Array.from(text).length;
}

function editDistance(previous: string, next: string): number {
  const before = Array.from(previous);
  const after = Array.from(next);
  let common = after.map(() => 0).concat(0);
  for (const character of before) {
    const row = [0];
    for (const [index, other] of after.entries())
      row.push(
        character === other
          ? common[index] + 1
          : Math.max(common[index + 1], row[index]),
      );
    common = row;
  }
  return before.length + after.length - 2 * common[after.length];
}

function splitsSurrogatePair(text: string, index: number): boolean {
  const before = text.charCodeAt(index - 1);
  const after = text.charCodeAt(index);
  return (
    before >= 0xd800 && before <= 0xdbff && after >= 0xdc00 && after <= 0xdfff
  );
}

function randomText(next: () => number, length: number): string {
  const alphabet = ['a', 'b', 'c', '😀', '😁', '\n'];
  return Array.from(
    { length: Math.floor(next() * (length + 1)) },
    () => alphabet[Math.floor(next() * alphabet.length)],
  ).join('');
}

test('splices turn one text into another with the fewest inserted and deleted characters', () => {
  const next = random(29);
  for (let round = 0; round < 500; round++) {
    const previous = randomText(next, 14);
    const edited = randomText(next, 14);
    const { local, base } = pair(previous);

    const splices = textSplices(previous, edited);

    expect(applySplices(previous, splices)).toBe(edited);
    expect(commit(local, base, edited).body).toBe(edited);
    expect(
      splices.reduce(
        (total, splice) =>
          total +
          codePoints(
            previous.slice(splice.index, splice.index + splice.remove),
          ) +
          codePoints(splice.insert),
        0,
      ),
    ).toBe(editDistance(previous, edited));
    for (const [position, splice] of splices.entries()) {
      expect(splitsSurrogatePair(previous, splice.index)).toBe(false);
      expect(splitsSurrogatePair(previous, splice.index + splice.remove)).toBe(
        false,
      );
      expect(splice.remove + splice.insert.length).toBeGreaterThan(0);
      if (position > 0) {
        const before = splices[position - 1];
        expect(splice.index).toBeGreaterThan(before.index + before.remove);
      }
    }
  }
});

test('splices replace the changed range at once when a shortest edit is too long to find', () => {
  const previous = `${'a'.repeat(2_000)}Z${'b'.repeat(2_000)}`;
  const edited = `${'b'.repeat(2_000)}Z${'a'.repeat(2_000)}`;

  expect(textSplices(previous, edited)).toEqual([
    { index: 0, remove: previous.length, insert: edited },
  ]);
});

test('edits next to emoji keep surrogate pairs whole in the note', () => {
  for (const [previous, edited] of [
    ['😀', '😁😀'],
    ['x😀y', 'x😁y'],
    ['😀😀', '😀😁😀'],
  ]) {
    const { local, base } = pair(previous);

    expect(commit(local, base, edited).body).toBe(edited);
  }
});

test('separate local edits keep a concurrent remote edit between them', () => {
  const { local, remote, base } = pair('one two three');
  const remoteEdited = edit(remote, 4, 4);

  const committed = commit(local, base, 'ONE two three!');

  expect(merge(committed, remoteEdited).body).toBe('ONE three!');
});

test('stale text deletes only the characters it lacks', () => {
  const body = 'BASE-LINE-'.repeat(3);
  const { local, remote } = pair(body);
  const remoteEdited = edit(remote, 0, 0, 'REMOTE-EDIT');
  const live = merge(local, remoteEdited);

  const replaced = commit(live, noteVersion(live), `${body}!`);
  const concurrent = edit(remoteEdited, 'REMOTE-EDIT'.length + 4, 1, '_');

  expect(merge(replaced, concurrent).body).toBe(
    `${body.slice(0, 4)}_${body.slice(5)}!`,
  );
});

test('carries a keystroke on text the editor has not redrawn onto the rebased text', () => {
  const initial = `Founder ${'x'.repeat(30)}`;
  const shown = `aaa${initial}`;

  expect(
    carryEdit(shown, `aaaa${initial}`, `${shown} Remote`, {
      start: 4,
      end: 4,
    }),
  ).toEqual({
    body: `aaaa${initial} Remote`,
    selection: { start: 4, end: 4 },
  });
});

test('adopts the edited text when the editor shows the current text', () => {
  expect(carryEdit('abc', 'abXc', 'abc', { start: 3, end: 3 })).toEqual({
    body: 'abXc',
    selection: { start: 3, end: 3 },
  });
});

test('moves the selection onto the rebased text when nothing was typed', () => {
  expect(
    carryEdit('hello world', 'hello world', '>> hello rld', {
      start: 11,
      end: 11,
    }),
  ).toEqual({ body: '>> hello rld', selection: { start: 12, end: 12 } });
});

test('a keystroke made before rebased text is drawn saves both editors text', () => {
  const initial = `Founder ${'x'.repeat(30)}`;
  const { local, remote, base } = pair(initial);
  const remoteEdited = edit(remote, initial.length, 0, ' Remote');
  const typed = `aaa${initial}`;
  const live = merge(local, remoteEdited);

  const rebased = rebaseText(live, base, typed, { start: 3, end: 3 });
  const carried = carryEdit(typed, `aaaa${initial}`, rebased.body, {
    start: 4,
    end: 4,
  });
  const committed = commit(live, rebased.note, carried.body);

  expect(carried.selection).toEqual({ start: 4, end: 4 });
  expect(merge(remoteEdited, committed).body).toBe(`aaaa${initial} Remote`);
});

test('random edits carried onto rebased text keep both sides inserted text', () => {
  const next = random(23);
  for (let round = 0; round < 200; round++) {
    const shown = Array.from({ length: Math.floor(next() * 12) }, () =>
      String.fromCharCode(97 + Math.floor(next() * 3)),
    ).join('');
    const remoteIndex = Math.floor(next() * (shown.length + 1));
    const remoteInsert = `<R${round}>`;
    const body =
      shown.slice(0, remoteIndex) +
      remoteInsert +
      shown.slice(
        remoteIndex + Math.floor(next() * (shown.length - remoteIndex + 1)),
      );
    const localIndex = Math.floor(next() * (shown.length + 1));
    const localRemove = Math.floor(next() * (shown.length - localIndex + 1));
    const localInsert = `<L${round}>`;
    const edited =
      shown.slice(0, localIndex) +
      localInsert +
      shown.slice(localIndex + localRemove);
    const caret = localIndex + localInsert.length;

    const carried = carryEdit(shown, edited, body, {
      start: caret,
      end: caret,
    });

    expect(carried.body).toContain(localInsert);
    expect(carried.body).toContain(remoteInsert);
    expect(
      carried.body.slice(0, carried.selection!.start).endsWith(localInsert),
    ).toBe(true);
  }
});
