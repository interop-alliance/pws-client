/*!
 * Copyright (c) 2026 Interop Alliance. All rights reserved.
 */
/**
 * Shared type definitions for the PWS client.
 *
 * The PWS wire model (containment descriptions, listing/result shapes, backend
 * and quota shapes, the policy document, and the action vocabulary) now lives
 * in `@interop/storage-core`; this module re-exports it so the client's public
 * surface is unchanged for downstream consumers. It still declares the
 * client-local shapes: the JSON helpers, the `AddResult` of `collection.add()`,
 * the handle/delegation options, and the low-level `request()` input. ZCap and
 * signer types are re-used from `@interop/data-integrity-core`.
 */
import type {
  ICaveat,
  IZcap,
  IDelegatedZcap,
  IRootZcap
} from '@interop/data-integrity-core/zcap'
import type { IDID, ISigner } from '@interop/data-integrity-core'

import type {
  ActionInput,
  AUTHZ_PROFILE_SPEC_ID,
  AuthzProfileVersionEntry,
  CollectionGenerator,
  CollectionMetadata,
  PWS_SPEC_ID,
  ServiceDescriptionVersionEntry
} from '@interop/storage-core'

export type { ICaveat, IZcap, IDelegatedZcap, IRootZcap, IDID, ISigner }

/**
 * Re-export the shared PWS wire model from `@interop/storage-core`. A
 * container's description is its Metadata object: `SpaceMetadata` for a Space
 * and `CollectionMetadata` for a Collection, the latter carrying the
 * configuration members beside `custom` and the timestamps under one
 * validator. The resources-in-a-collection listing is
 * `CollectionResourcesList` and the collections-in-a-space listing is
 * `CollectionsList`.
 */
export type {
  Action,
  ActionInput,
  ChangeDocument,
  ChangesCheckpoint,
  ChangesPage,
  ContainerChangeDocument,
  PolicyChangeDocument,
  ResourceChangeDocument,
  SpaceMetadata,
  CollectionEncryption,
  CollectionEncryptionEpoch,
  CollectionEncryptionRecipient,
  PolicyDocument,
  PolicyTombstone,
  LinkSet,
  LinkSetEntry,
  CollectionSummary,
  CollectionTombstoneSummary,
  CollectionsList,
  SpaceSummary,
  SpaceListing,
  ResourceSummary,
  CollectionResourcesList,
  ResourceMetadata,
  ResourceMetadataCustom,
  CollectionMetadata,
  CollectionGenerator,
  ImportStats,
  BackendReference,
  BackendDescriptor,
  BackendRegistration,
  BackendConnectionInput,
  BackendConnectionPublic,
  StorageLimit,
  CollectionUsage,
  BackendUsage,
  SpaceQuotaReport,
  ReplicaRegistration,
  ReplicaSummary,
  ReplicaRole,
  ReplicaListing,
  ReplicaStatus,
  ReplicaCollectionStatus,
  ReplicaStallReason,
  WriteStamp,
  ServiceDescription,
  ServiceDescriptionVersionEntry,
  PwsVersionEntry,
  AuthzProfileVersionEntry
} from '@interop/storage-core'

import type {
  BackendReference,
  CollectionEncryption,
  PwsVersionEntry,
  ResourceMetadataCustom,
  ServiceDescription
} from '@interop/storage-core'

/**
 * The user-writable metadata `custom` value as a caller passes it in. The
 * second arm keeps `name` / `tags` checked at their stored types on an object
 * literal (a mistyped member is a compile error, unlike a bare
 * `Record<string, unknown>` arm) while admitting extra members -- the
 * Collection-level `custom` carries the persisted `indexSchema` alongside
 * them, and storage-core types the stored value as an open object. The plain
 * `ResourceMetadataCustom` arm admits a value already narrowed to the stored
 * interface (the natural `getMeta`-to-`setMeta` round-trip), which the
 * index-signature arm alone would reject for lacking an index signature.
 */
export type ResourceMetadataCustomInput =
  | ResourceMetadataCustom
  | {
      name?: string
      tags?: Record<string, string>
      [key: string]: unknown
    }

/**
 * The Collection's blinded-index HMAC key, as it appears on the `encryption`
 * descriptor: the key `id` (the value an envelope's `indexed[].hmac.id` and a
 * blinded query's `index` name), its `type` (`'Sha256HmacKey2019'`), and the
 * 32-byte HMAC secret wrapped once per recipient -- the same JWE `recipients`
 * entry shape and `ECDH-ES+A256KW` wrap the epoch secrets use, so a recipient
 * receives the blinding key exactly the way it receives epoch keys.
 *
 * The key is installed at Collection provisioning or never, and never rotates:
 * blinded tokens must compare across the Collection's whole history. Removing a
 * recipient drops its wrap entry as housekeeping only -- the key is unchanged,
 * so a removed recipient keeps it (a documented revocation asymmetry).
 *
 * A named alias for the descriptor's own `hmac` member, so the blinding-key
 * code can refer to the shape by name.
 */
export type CollectionEncryptionHmac = NonNullable<CollectionEncryption['hmac']>

/**
 * A `CollectionEncryption` descriptor known to carry the blinded-index `hmac`
 * member. `CollectionEncryption` declares `hmac` natively, so this is now an
 * alias; the name is kept because the blinding-key code reads better naming the
 * member it works with.
 */
export type EncryptionWithHmac = CollectionEncryption

/**
 * The client-writable configuration members of a Collection Metadata object --
 * the shape shared by `Collection.configure` and
 * `Collection.replaceDescription` and the single place a new writable member is
 * declared (the inclusion rule lives in `collectionWritableFields`).
 *
 * The object's other writable members are not configuration and are not listed
 * here: `custom` (and its `epoch` stamp) is written through `setMeta`, which
 * preserves these, exactly as a configuration write preserves `custom`.
 */
export interface CollectionWritableFields {
  name?: string
  backend?: BackendReference
  encryption?: CollectionEncryption
  /**
   * The application the Collection was provisioned for: its DID (`id`), the
   * Web origin that DID was bound to at provisioning time (`origin`), and its
   * canonical URL (`url`). Controller-asserted attribution (the server
   * persists it but does not verify it), writable at create AND update, so a
   * wallet can backfill an existing Collection on reconnect. A write carrying
   * it replaces the stored object whole, and a write that leaves it out keeps
   * the stored one.
   */
  generator?: CollectionGenerator
  /**
   * The server-side processing declared for a plaintext Collection (its
   * `indexes` for the `equality` query profile); the served member's own type.
   * Like `generator`, a configuration member with keep-if-omitted wire
   * semantics: a supplied object replaces the stored one whole, and a write that leaves it
   * out carries the stored one forward rather than clearing it. Mutually
   * exclusive with `encryption` by presence, which the server enforces.
   */
  plaintext?: CollectionMetadata['plaintext']
}

/**
 * A JSON-serializable value, the shape stored for JSON resources and
 * descriptions.
 */
export type JsonPrimitive = string | number | boolean | null
export interface JsonObject {
  [key: string]: Json
}
export type JsonArray = Json[]
export type Json = JsonPrimitive | JsonObject | JsonArray

/**
 * The value accepted by a resource write (`put`/`add`): a JSON object or array,
 * binary as a `Blob`/`Uint8Array`, or binary as a `ReadableStream<Uint8Array>`.
 * A top-level JSON primitive (`string`/`number`/`boolean`/`null`) is
 * intentionally excluded -- the wire and EDV paths only carry container JSON,
 * so wrap a bare primitive in an object or array before storing it.
 *
 * A stream is accepted only by an encrypted collection, which writes it
 * through the chunked-stream path (a document plus chunk resources) without
 * buffering it. A plaintext collection refuses it with `ValidationError`: a
 * signed request carries a `Digest` of its whole body, so a stream cannot be
 * sent as one plaintext resource. Buffer it into a `Blob` first there.
 */
export type ResourceData =
  JsonObject | JsonArray | Blob | Uint8Array | ReadableStream<Uint8Array>

/**
 * Return shape of `collection.add()` (server-generated resource id + location).
 */
export interface AddResult {
  id: string
  url: string
  contentType?: string
  /**
   * The created resource's strong `ETag` validator. Pass it to a later
   * `put(id, data, { ifMatch })` for a lost-update-safe update. Absent only
   * where the header did not reach the client (a browser client needs `ETag`
   * in the server's `Access-Control-Expose-Headers`).
   */
  etag?: string
}

/**
 * One page of `collection.find()` results: the matching resources, decoded
 * (decrypted) the way `get()` decodes them, plus the means to ask for more.
 * `cursor` is present exactly when `hasMore` is `true`; pass it back as
 * `find({ ..., cursor })` to continue. It is an opaque server token, not an
 * offset.
 */
export interface FindPage {
  items: Array<{ id: string; data: Json | Blob }>
  hasMore: boolean
  cursor?: string
}

/**
 * A per-handle client-side encryption override -- the escape hatch / bootstrap
 * path that takes precedence over the Collection's declared `encryption`
 * descriptor AND skips the descriptor-discovery round-trip:
 *
 * - a `CollectionEncryption` descriptor -- treat the collection as encrypted
 *   under it, pulling keys from the client's keystore. The descriptor is
 *   forwarded whole to the provider, so pass the full epoch-bearing form (a
 *   bare `{ scheme: 'edv' }` is refused fail-closed: routing needs the
 *   key-epoch roster).
 * - the same descriptor with `keys` -- additionally supply the key material
 *   inline (opaque to core; the encryption provider interprets it per
 *   `scheme`) instead of the keystore.
 * - `'plaintext'` -- force plaintext even if a descriptor / keystore would encrypt.
 *
 * The non-`'plaintext'` forms require the `PwsClient` to be constructed with an
 * `encryption` provider (which turns a descriptor + keys into a codec).
 */
export type EncryptionOverride =
  (CollectionEncryption & { keys?: unknown }) | 'plaintext'

/**
 * What service discovery learned about the server (`pws.service()`): the
 * service description as read, and the version entries this client chose
 * from it.
 *
 * - `description` -- the whole document, including `specs` entries for other
 *   specifications and the optional `instance` disclosure. The client gates no
 *   behavior on `instance`.
 * - `version` -- the chosen PWS specification version, such as `"0.5"`.
 * - `entry` -- the chosen PWS version entry.
 * - `entries` -- the chosen version entry of each specification the client
 *   selects a version for, keyed by the specification's identifier. The PWS
 *   and zCap authorization profile entries are always present. The profile's
 *   entry carries the `signatureAlgorithms` and `zcapCryptosuites` the server
 *   accepts, when it lists them. A companion specification (encrypted
 *   collections, replication, the client annex, the wallet profile) has an
 *   entry only when the server lists a version of it this client speaks.
 * - `spacesUrl` -- the absolute Spaces Repository URL from the PWS entry's
 *   `spaces` member, the URL `createSpace` and `listSpaces` address. Absent
 *   when the server does not implement the Spaces Repository.
 * - `hasFeature({ spec, feature })` -- whether the chosen entry of the
 *   specification `spec` lists the token `feature`. The vocabulary is open. An
 *   absent token, an absent array, and a `spec` with no chosen entry all read
 *   as unsupported.
 */
export interface ServiceInfo {
  description: ServiceDescription
  version: string
  entry: PwsVersionEntry
  entries: {
    [PWS_SPEC_ID]: PwsVersionEntry
    [AUTHZ_PROFILE_SPEC_ID]: AuthzProfileVersionEntry
    [spec: string]: ServiceDescriptionVersionEntry | undefined
  }
  spacesUrl?: string
  hasFeature(options: { spec: string; feature: string }): boolean
}

/**
 * Options accepted by every handle factory (`space()`, `collection()`,
 * `resource()`). A bound `capability` is attached to every request the handle
 * makes.
 */
export interface HandleOptions {
  capability?: IZcap
  /**
   * Per-handle client-side encryption override (see {@link EncryptionOverride}).
   * Omit to let the Collection's declared `encryption` descriptor decide.
   */
  encryption?: EncryptionOverride
}

/**
 * Options for the general delegation primitive (`pws.grant()`) and the
 * `space`/`collection` sugar.
 *
 * @property to              the delegate's controller DID
 * @property actions         allowed actions (aliases or raw HTTP verbs)
 * @property [expires]       expiration; defaults to ezcap's 5-minute default
 * @property [target]        invocationTarget URL; filled by scoped grants
 * @property [capability]    parent capability to attenuate / re-delegate
 * @property [spaceUrl]      the Space the grant is rooted in, so it can be
 *   revoked at that Space; filled by scoped grants. Omit it for a server
 *   with no Space hierarchy (fixed collections, or resources alone): the
 *   grant is then rooted at `target`'s own root capability (ezcap's
 *   default) and is not Space-revocable. Ignored when `capability` is
 *   given: a re-delegation is rooted wherever its parent's chain is
 * @property [caveats]       caveats that restrict the grant, each an object
 *   with a `type`, such as `OWN_RESOURCES_ONLY_CAVEAT`. A caveat binds every
 *   capability delegated beneath the grant, so a re-delegation does not
 *   repeat it. The grant is refused with `CaveatNotSupportedError` unless
 *   the server lists each `type` in the `zcapCaveats` of its service
 *   description
 */
export interface GrantOptions {
  to: string
  actions: ActionInput[]
  expires?: string | Date
  target?: string
  capability?: IZcap
  spaceUrl?: string
  caveats?: ICaveat[]
}

/**
 * Input for the low-level `pws.request()` escape hatch: an absolute `url`
 * (every URL this client addresses is derived from a Space URL the server
 * named, so there is no server root to resolve a path against).
 */
export interface RequestInput {
  url: string
  method?: string
  action?: string
  headers?: Record<string, string>
  json?: object
  body?: Blob | Uint8Array
  capability?: IZcap
}

/**
 * Maps a capability's DID URL `invocationTarget` to the https URL it
 * dereferences to. The same name and shape as the `dereferenceTarget` hooks
 * of `@interop/zcap` and `@interop/ezcap`. The result is an https URL (or an
 * http URL on a loopback host) with no query or fragment.
 */
export type DereferenceTarget = (options: {
  invocationTarget: string
}) => Promise<string>
