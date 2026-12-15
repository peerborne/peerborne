import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from 'react';
import type {
  NoteVersion,
  PeerborneNoteSession,
  TextSelection,
} from './peerborne-note.js';
import { carryEdit } from './note-text.js';

export interface EditorSelection extends TextSelection {
  readonly direction: 'forward' | 'backward' | 'none';
}

interface PendingSelection extends EditorSelection {
  readonly text: string;
}

export function editorSelection(
  element: HTMLTextAreaElement | null,
): EditorSelection | undefined {
  return element && element === document.activeElement
    ? {
        start: element.selectionStart,
        end: element.selectionEnd,
        direction: element.selectionDirection,
      }
    : undefined;
}

export function useNoteEditor({
  session,
  active,
  onSaveError,
  onClearError,
}: {
  readonly session: PeerborneNoteSession | undefined;
  readonly active: boolean;
  readonly onSaveError: (message: string) => void;
  readonly onClearError: () => void;
}) {
  const [body, setBody] = useState('');
  const bodyRef = useRef('');
  const baseRef = useRef<NoteVersion | undefined>(undefined);
  const textareaRef = useRef<HTMLTextAreaElement>(null);
  const shownRef = useRef('');
  const observedRef = useRef<
    | { readonly element: HTMLTextAreaElement; readonly value: string }
    | undefined
  >(undefined);
  const composingRef = useRef(false);
  const pendingSelectionRef = useRef<PendingSelection | undefined>(undefined);
  const [localPending, setLocalPending] = useState(false);
  const [editFailed, setEditFailed] = useState(false);
  const saveTimerRef = useRef<number | undefined>(undefined);
  const committingRef = useRef(false);
  const commitAgainRef = useRef(false);
  const staleRetriesRef = useRef(0);
  const commitRef = useRef<() => Promise<void>>(async () => undefined);

  const updatePending = useCallback(() => {
    setLocalPending(
      committingRef.current ||
        (baseRef.current !== undefined &&
          bodyRef.current !== baseRef.current.body),
    );
  }, []);

  const showBody = useCallback((text: string, selection?: EditorSelection) => {
    pendingSelectionRef.current = selection && { ...selection, text };
    setBody(text);
  }, []);

  const showNote = useCallback(
    (note: NoteVersion) => {
      baseRef.current = note;
      bodyRef.current = note.body;
      composingRef.current = false;
      showBody(note.body);
      setEditFailed(false);
      updatePending();
    },
    [showBody, updatePending],
  );

  const reconcile = useCallback(() => {
    const base = baseRef.current;
    if (!session || !base || committingRef.current) return;
    const composing = composingRef.current;
    const pending = pendingSelectionRef.current;
    const selection = composing
      ? undefined
      : shownRef.current === bodyRef.current
        ? editorSelection(textareaRef.current)
        : pending?.text === bodyRef.current
          ? pending
          : undefined;
    let rebased;
    try {
      rebased = session.rebase(base, bodyRef.current, selection);
    } catch {
      return;
    }
    baseRef.current = rebased.note;
    if (rebased.body !== bodyRef.current) {
      bodyRef.current = rebased.body;
      if (!composing)
        showBody(
          rebased.body,
          selection &&
            rebased.selection && {
              ...rebased.selection,
              direction: selection.direction,
            },
        );
    }
    updatePending();
  }, [session, showBody, updatePending]);

  const scheduleCommit = useCallback(() => {
    if (saveTimerRef.current !== undefined) {
      window.clearTimeout(saveTimerRef.current);
    }
    saveTimerRef.current = window.setTimeout(() => {
      saveTimerRef.current = undefined;
      void commitRef.current();
    }, 350);
  }, []);

  const commit = useCallback(async () => {
    if (saveTimerRef.current !== undefined) {
      window.clearTimeout(saveTimerRef.current);
      saveTimerRef.current = undefined;
    }
    const base = baseRef.current;
    if (!session || !base) return;
    if (committingRef.current) {
      commitAgainRef.current = true;
      return;
    }
    const target = bodyRef.current;
    if (target === base.body) return;
    committingRef.current = true;
    commitAgainRef.current = false;
    updatePending();
    let retry: 'now' | 'later' | undefined;
    try {
      const update = await session.updateBody(base, target);
      if (update.kind === 'stale') {
        staleRetriesRef.current++;
        retry = staleRetriesRef.current <= 3 ? 'now' : 'later';
      } else {
        staleRetriesRef.current = 0;
        if (update.version) baseRef.current = update.version;
        setEditFailed(update.kind === 'failed');
        if (update.kind === 'failed' && session.storageStatus !== 'evicted')
          onSaveError(
            'The latest edit could not be saved. Keep this tab open and try again.',
          );
      }
    } catch {
      setEditFailed(true);
      if (session.storageStatus !== 'evicted')
        onSaveError(
          'The latest edit could not be saved. Keep this tab open and try again.',
        );
    } finally {
      committingRef.current = false;
      reconcile();
      updatePending();
      if (retry === 'later') scheduleCommit();
      else if (retry === 'now' || commitAgainRef.current)
        void commitRef.current();
    }
  }, [onSaveError, reconcile, scheduleCommit, session, updatePending]);
  commitRef.current = commit;

  useEffect(() => {
    if (!session || !active) return;
    return session.onNote(() => reconcile());
  }, [active, reconcile, session]);

  useLayoutEffect(() => {
    const element = textareaRef.current;
    const observed = observedRef.current;
    if (
      !element ||
      (observed?.element === element && observed.value === element.value)
    )
      return;
    observedRef.current = { element, value: element.value };
    shownRef.current = element.value;
    const selection = pendingSelectionRef.current;
    pendingSelectionRef.current = undefined;
    if (selection?.text === element.value && element === document.activeElement)
      element.setSelectionRange(
        selection.start,
        selection.end,
        selection.direction,
      );
  });

  useEffect(() => {
    if (!active) return;
    const unsaved = () =>
      committingRef.current ||
      bodyRef.current !== baseRef.current?.body ||
      session?.storageStatus !== 'saved';
    const flush = () => {
      if (bodyRef.current !== baseRef.current?.body) void commitRef.current();
    };
    const beforeUnload = (event: BeforeUnloadEvent) => {
      flush();
      if (!unsaved()) return;
      event.preventDefault();
      event.returnValue = '';
    };
    const visibilityChange = () => {
      if (document.visibilityState === 'hidden') flush();
    };
    window.addEventListener('beforeunload', beforeUnload);
    document.addEventListener('visibilitychange', visibilityChange);
    return () => {
      window.removeEventListener('beforeunload', beforeUnload);
      document.removeEventListener('visibilitychange', visibilityChange);
    };
  }, [active, session]);

  useEffect(
    () => () => {
      if (saveTimerRef.current !== undefined) {
        window.clearTimeout(saveTimerRef.current);
      }
    },
    [],
  );

  const editBody = (element: HTMLTextAreaElement) => {
    const text = element.value;
    observedRef.current = { element, value: text };
    if (composingRef.current && shownRef.current !== bodyRef.current) {
      setBody(text);
      return;
    }
    const selection = editorSelection(element);
    const edited = carryEdit(
      shownRef.current,
      text,
      bodyRef.current,
      selection,
    );
    shownRef.current = text;
    bodyRef.current = edited.body;
    showBody(
      edited.body,
      edited.body !== text && selection && edited.selection
        ? { ...edited.selection, direction: selection.direction }
        : undefined,
    );
    onClearError();
    updatePending();
    scheduleCommit();
  };

  const flushBodyUpdate = () => {
    if (
      saveTimerRef.current !== undefined ||
      bodyRef.current !== baseRef.current?.body
    )
      void commit();
  };

  const hasUnsavedBody = () => bodyRef.current !== baseRef.current?.body;

  return {
    body,
    textareaRef,
    composingRef,
    localPending,
    editFailed,
    commit,
    showNote,
    editBody,
    flushBodyUpdate,
    hasUnsavedBody,
  };
}
