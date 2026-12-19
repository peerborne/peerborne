import { useEffect, useRef, useState } from 'react';
import { useVaultDocumentState as usePeerborneDocumentState } from './vault-session';
import { Form } from 'react-bootstrap';
import { PermissionsTable } from './PermissionsTable';
import { YjsPeerborne } from './utils';
import Delta from 'quill-delta';
import * as Y from 'yjs';

export function PasswordEditor({
  indexPath,
  passwordId,
  peerborne,
  kemKeyPair,
}: {
  indexPath: string;
  passwordId?: string;
  peerborne: YjsPeerborne;
  kemKeyPair: CryptoKeyPair;
}) {
  const [, changePasswords] = usePeerborneDocumentState(peerborne, indexPath);
  const [doc, changeDoc, , error] = usePeerborneDocumentState(
    peerborne,
    `/passwords/${passwordId}`,
  );

  const id = (doc && doc.getText('id').toString()) || passwordId;
  const docName = (doc && doc.getText('name').toString()) || '';
  const docValue = (doc && doc.getText('value').toString()) || '';

  const [nameDraft, setNameDraft] = useState(docName);
  const [valueDraft, setValueDraft] = useState(docValue);
  const docRef = useRef(doc);
  docRef.current = doc;
  const passwordIdRef = useRef(passwordId);
  passwordIdRef.current = passwordId;
  const nameRef = useRef(docName);
  const valueRef = useRef(docValue);
  const nameInFlight = useRef(0);
  const valueInFlight = useRef(0);

  useEffect(() => {
    nameInFlight.current = 0;
    valueInFlight.current = 0;
  }, [passwordId]);

  useEffect(() => {
    if (nameInFlight.current === 0) {
      nameRef.current = docName;
      setNameDraft(docName);
    }
  }, [doc, docName, passwordId]);

  useEffect(() => {
    if (valueInFlight.current === 0) {
      valueRef.current = docValue;
      setValueDraft(docValue);
    }
  }, [doc, docValue, passwordId]);

  if (error)
    return (
      <p role="alert">
        Could not open this secret. Its saved data was left unchanged.
      </p>
    );
  if (!doc) return <p>Opening the secret…</p>;

  return (
    <Form>
      <Form.Label column="sm">ID: {id}</Form.Label>
      <Form.Group className="mb-3" controlId="exampleForm.ControlInput1">
        <Form.Label column="sm">Name</Form.Label>
        <Form.Control
          placeholder="Enter a name here..."
          value={nameDraft}
          onChange={(e) => {
            if (!id) {
              return;
            }
            const previous = nameRef.current;
            const next = e.target.value;
            nameRef.current = next;
            setNameDraft(next);

            const a = new Delta().insert(previous);
            const b = new Delta().insert(next);
            const diff = a.diff(b);

            const editPasswordId = passwordId;
            nameInFlight.current++;
            Promise.resolve(
              changeDoc((current) => {
                current.getText('name').applyDelta(diff.ops);
              }),
            ).finally(() => {
              if (passwordIdRef.current !== editPasswordId) return;
              nameInFlight.current = Math.max(0, nameInFlight.current - 1);
              if (nameInFlight.current === 0) {
                const committed =
                  docRef.current?.getText('name').toString() ?? '';
                if (nameRef.current !== committed) {
                  nameRef.current = committed;
                  setNameDraft(committed);
                }
              }
            });
            changePasswords((currentIndex) => {
              currentIndex
                .getArray<Y.Map<Y.Text>>('passwords')
                .forEach((ymap) => {
                  const tIdRef = ymap.get('id');
                  const tId = tIdRef && tIdRef.toString();
                  if (tId === id) {
                    let tRef = ymap.get('name');
                    if (!tRef) {
                      tRef = new Y.Text();
                      ymap.set('name', tRef);
                    }
                    tRef && tRef.applyDelta(diff.ops);
                  }
                });
            });
          }}
        />
      </Form.Group>
      <Form.Group className="mb-3" controlId="exampleForm.ControlTextarea1">
        <Form.Label column="sm">Value</Form.Label>
        <Form.Control
          as="textarea"
          rows={3}
          placeholder="Enter a secret here..."
          value={valueDraft}
          onChange={(e) => {
            if (!id) {
              return;
            }
            const previous = valueRef.current;
            const next = e.target.value;
            valueRef.current = next;
            setValueDraft(next);

            const a = new Delta().insert(previous);
            const b = new Delta().insert(next);
            const diff = a.diff(b);

            const editPasswordId = passwordId;
            valueInFlight.current++;
            Promise.resolve(
              changeDoc((current) => {
                current.getText('value').applyDelta(diff.ops);
              }),
            ).finally(() => {
              if (passwordIdRef.current !== editPasswordId) return;
              valueInFlight.current = Math.max(0, valueInFlight.current - 1);
              if (valueInFlight.current === 0) {
                const committed =
                  docRef.current?.getText('value').toString() ?? '';
                if (valueRef.current !== committed) {
                  valueRef.current = committed;
                  setValueDraft(committed);
                }
              }
            });
          }}
        />
      </Form.Group>
      {/* Sharing Controls */}
      <Form.Label column="sm">Permissions</Form.Label>
      <PermissionsTable
        passwordId={passwordId}
        peerborne={peerborne}
        kemKeyPair={kemKeyPair}
      />
    </Form>
  );
}
