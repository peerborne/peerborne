import type { AuthProvider } from './auth-provider.js';
import type {
  GroupDocumentEncryptionMaterial,
  GroupSecurityCoordinator,
  GroupSecurityDocumentContext,
  GroupSecurityDocumentPreparation,
} from './group-security-coordinator.js';
import type { CapturedDocumentMember } from './policy/authority-capture.js';
import { copyUnsharedUint8Array, equalBytes } from './internal/bytes.js';
import {
  decodeEncryptedDocumentCatchUp,
  documentCatchUpAAD,
  encodeEncryptedDocumentCatchUp,
  type DocumentCatchUpKind,
} from './document-catch-up-wire.js';
import {
  decodeEncryptedDocumentContent,
  decodeSignedDocumentContent,
  documentContentAAD,
  documentContextsMatch,
  encodeDocumentContent,
  encodeEncryptedDocumentContent,
  encodeSignedDocumentContent,
} from './document-security-wire.js';
import type {
  AuthorityLease,
  OwnFrame,
  SealedStage,
} from './coordinated-document-types.js';

export interface CoordinatedSealedCryptoOptions<
  PrivateKey,
  PublicKey,
  DocumentKey,
> {
  readonly documentId: string;
  readonly genesisId: Uint8Array;
  readonly coordinator: GroupSecurityCoordinator;
  readonly auth: AuthProvider<PrivateKey, PublicKey, DocumentKey>;
  readonly privateKey: PrivateKey;
  readonly publicKey: PublicKey;
  readonly isUsableForKey: () => boolean;
  readonly getAuthority: (
    context: GroupSecurityDocumentContext,
  ) => AuthorityLease;
}

export class CoordinatedSealedCrypto<PrivateKey, PublicKey, DocumentKey> {
  private material?: {
    context: GroupSecurityDocumentContext;
    value: GroupDocumentEncryptionMaterial;
  };
  private deriving?: {
    readonly context: GroupSecurityDocumentContext;
    readonly value: Promise<GroupDocumentEncryptionMaterial>;
  };

  constructor(
    private readonly options: CoordinatedSealedCryptoOptions<
      PrivateKey,
      PublicKey,
      DocumentKey
    >,
  ) {}

  clear(): void {
    this.material = undefined;
  }

  async key(
    context: GroupSecurityDocumentContext,
    work: GroupSecurityDocumentPreparation,
  ): Promise<GroupDocumentEncryptionMaterial> {
    if (
      !this.material ||
      !documentContextsMatch(this.material.context, context)
    ) {
      this.material = {
        context,
        value: await work.deriveEncryptionMaterial(this.options.documentId),
      };
    }
    return this.material.value;
  }

  /** Derive this document's key for `context` once, outside the document queue. */
  materialFor(
    context: GroupSecurityDocumentContext,
  ): Promise<GroupDocumentEncryptionMaterial> {
    if (this.material && documentContextsMatch(this.material.context, context))
      return Promise.resolve(this.material.value);
    const pending = this.deriving;
    if (pending && documentContextsMatch(pending.context, context))
      return pending.value;
    let material: GroupDocumentEncryptionMaterial | undefined;
    const value = this.options.coordinator
      .runDocumentOperation(
        context,
        new Uint8Array(),
        async (captured, _input, _signal, work) => {
          material = await this.key(captured, work);
          return {
            isAuthorizationCurrent: () => this.options.isUsableForKey(),
            commit: () => {},
          };
        },
      )
      .then(() => material!);
    const forget = () => {
      if (this.deriving?.value === value) this.deriving = undefined;
    };
    this.deriving = { context, value };
    value.then(forget, forget);
    return value;
  }

  /** Current epoch key and content binding that every accepted frame decrypts under. */
  async frameKey(): Promise<{
    material: GroupDocumentEncryptionMaterial;
    aad: Uint8Array;
  }> {
    const context = this.options.coordinator.documentContext;
    const { headId } = this.options.getAuthority(context);
    const material = await this.materialFor(context);
    return {
      material,
      aad: documentContentAAD(this.options.documentId, context, headId),
    };
  }

  async decryptsUnder(
    frame: Uint8Array,
    { material, aad }: Awaited<ReturnType<typeof this.frameKey>>,
  ): Promise<boolean> {
    const envelope = decodeEncryptedDocumentContent(frame);
    if (!equalBytes(envelope.epochTag, material.epochTag)) return false;
    try {
      await crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: envelope.nonce as Uint8Array<ArrayBuffer>,
          additionalData: aad as Uint8Array<ArrayBuffer>,
        },
        material.key,
        envelope.ciphertext as Uint8Array<ArrayBuffer>,
      );
      return true;
    } catch {
      return false;
    }
  }

  async openTopicCatchUp(
    context: GroupSecurityDocumentContext,
    aad: Uint8Array,
    envelope: {
      epochTag: Uint8Array;
      nonce: Uint8Array;
      ciphertext: Uint8Array;
    },
  ): Promise<ReturnType<typeof decodeSignedDocumentContent> | undefined> {
    const material = await this.materialFor(context);
    if (!equalBytes(envelope.epochTag, material.epochTag)) return undefined;
    let plaintext: Uint8Array;
    try {
      plaintext = new Uint8Array(
        await crypto.subtle.decrypt(
          {
            name: 'AES-GCM',
            iv: envelope.nonce as Uint8Array<ArrayBuffer>,
            additionalData: aad as Uint8Array<ArrayBuffer>,
          },
          material.key,
          envelope.ciphertext as Uint8Array<ArrayBuffer>,
        ),
      );
    } catch {
      return undefined;
    }
    return decodeSignedDocumentContent(plaintext);
  }

  openCatchUp(
    stage: SealedStage,
    kind: DocumentCatchUpKind,
    frame: Uint8Array,
  ) {
    return this.openSealed(
      stage,
      documentCatchUpAAD(kind, stage.binding),
      kind === 'request' || kind === 'checkpoint'
        ? decodeEncryptedDocumentContent(frame)
        : decodeEncryptedDocumentCatchUp(kind, frame),
    );
  }

  async openSealed(
    stage: SealedStage,
    aad: Uint8Array,
    envelope: {
      epochTag: Uint8Array;
      nonce: Uint8Array;
      ciphertext: Uint8Array;
    },
  ) {
    if (!equalBytes(envelope.epochTag, stage.material.epochTag))
      throw new Error('Document catch-up epoch is unavailable');
    const { value } = await stage.work.observe<ArrayBuffer>(
      (async () =>
        crypto.subtle.decrypt(
          {
            name: 'AES-GCM',
            iv: envelope.nonce as Uint8Array<ArrayBuffer>,
            additionalData: aad as Uint8Array<ArrayBuffer>,
          },
          stage.material.key,
          envelope.ciphertext as Uint8Array<ArrayBuffer>,
        ))(),
    );
    return decodeSignedDocumentContent(new Uint8Array(value));
  }

  verifyCatchUp(
    stage: Pick<SealedStage, 'work'>,
    body: ReturnType<typeof decodeSignedDocumentContent>,
    member: CapturedDocumentMember,
  ): Promise<void> {
    return this.verifySigned(body, member, async <T,>(value: unknown) =>
      (await stage.work.observe<T>(value)).value,
    );
  }

  async verifySigned(
    body: ReturnType<typeof decodeSignedDocumentContent>,
    member: CapturedDocumentMember,
    observe: <T>(value: unknown) => Promise<T> = async <T,>(value: unknown) =>
      (await value) as T,
  ): Promise<void> {
    const key = await observe<PublicKey>(
      this.options.auth.deserializePublicKey(member.publicKey),
    );
    const canonical = await observe<string>(
      this.options.auth.serializePublicKey(key),
    );
    if (canonical !== member.publicKey)
      throw new Error('Noncanonical document catch-up signer');
    const verified = await observe<boolean>(
      this.options.auth.verify(
        body.unsigned.slice(),
        key,
        body.signature.slice(),
      ),
    );
    if (verified !== true)
      throw new Error('Invalid document catch-up signature');
  }

  sealCatchUp(
    stage: SealedStage,
    kind: DocumentCatchUpKind,
    unsigned: Uint8Array,
    member: CapturedDocumentMember,
  ): Promise<Uint8Array> {
    return this.sealSigned(
      stage,
      documentCatchUpAAD(kind, stage.binding),
      unsigned,
      member,
      kind === 'request' || kind === 'checkpoint'
        ? encodeEncryptedDocumentContent
        : (epochTag, nonce, ciphertext) =>
            encodeEncryptedDocumentCatchUp(kind, epochTag, nonce, ciphertext),
    );
  }

  async sealSigned(
    stage: SealedStage,
    aad: Uint8Array,
    unsigned: Uint8Array,
    member: CapturedDocumentMember,
    outer: (
      epochTag: Uint8Array,
      nonce: Uint8Array,
      ciphertext: Uint8Array,
    ) => Uint8Array,
  ): Promise<Uint8Array> {
    const { value: canonical } = await stage.work.observe<string>(
      this.options.auth.serializePublicKey(this.options.publicKey),
    );
    if (canonical !== member.publicKey)
      throw new Error('Document signing identity mismatch');
    const { value: rawSignature } = await stage.work.observe<Uint8Array>(
      this.options.auth.sign(unsigned.slice(), this.options.privateKey),
    );
    const signature = copyUnsharedUint8Array(
      rawSignature,
      1,
      1024,
      'document catch-up signature',
    );
    const { value: verified } = await stage.work.observe<boolean>(
      this.options.auth.verify(
        unsigned.slice(),
        this.options.publicKey,
        signature.slice(),
      ),
    );
    if (verified !== true)
      throw new Error('Local catch-up signature does not match its authority');
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const { value: ciphertext } = await stage.work.observe<ArrayBuffer>(
      (async () =>
        crypto.subtle.encrypt(
          {
            name: 'AES-GCM',
            iv: nonce,
            additionalData: aad as Uint8Array<ArrayBuffer>,
          },
          stage.material.key,
          encodeSignedDocumentContent(
            unsigned,
            signature,
          ) as Uint8Array<ArrayBuffer>,
        ))(),
    );
    return outer(stage.material.epochTag, nonce, new Uint8Array(ciphertext));
  }

  /**
   * Sign one of this author's accepted frames again and seal it under the
   * current epoch with a fresh nonce.
   */
  async resealOwn(
    frame: OwnFrame,
    authorityHead: Uint8Array,
    material: GroupDocumentEncryptionMaterial,
    aad: Uint8Array,
  ): Promise<Uint8Array | undefined> {
    if (
      !documentContextsMatch(
        frame.context,
        this.options.coordinator.documentContext,
      ) ||
      !equalBytes(frame.authorityHead, authorityHead)
    )
      return undefined;
    try {
      const unsigned = encodeDocumentContent({
        documentId: this.options.documentId,
        genesisId: this.options.genesisId,
        authorityHead: frame.authorityHead,
        context: frame.context,
        memberId: this.options.coordinator.localMemberId,
        sequence: frame.sequence,
        parent: frame.parent,
        kind: 'change',
        changes: frame.changes,
      });
      const hash = new Uint8Array(
        await crypto.subtle.digest(
          'SHA-256',
          unsigned as Uint8Array<ArrayBuffer>,
        ),
      );
      if (!equalBytes(hash, frame.hash)) return undefined;
      const signature = copyUnsharedUint8Array(
        await this.options.auth.sign(unsigned.slice(), this.options.privateKey),
        1,
        1024,
        'document signature',
      );
      if (
        (await this.options.auth.verify(
          unsigned.slice(),
          this.options.publicKey,
          signature.slice(),
        )) !== true
      )
        return undefined;
      const nonce = crypto.getRandomValues(new Uint8Array(12));
      const ciphertext = await crypto.subtle.encrypt(
        {
          name: 'AES-GCM',
          iv: nonce,
          additionalData: aad as Uint8Array<ArrayBuffer>,
        },
        material.key,
        encodeSignedDocumentContent(
          unsigned,
          signature,
        ) as Uint8Array<ArrayBuffer>,
      );
      return encodeEncryptedDocumentContent(
        material.epochTag,
        nonce,
        new Uint8Array(ciphertext),
      );
    } catch {
      return undefined;
    }
  }
}
