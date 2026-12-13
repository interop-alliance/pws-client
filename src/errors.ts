/*!
 * Copyright (c) 2026 Interop Alliance. All rights reserved.
 */
/**
 * Typed error hierarchy for the PWS client. A `PwsError` base carries the
 * server's `application/problem+json` fields (`status` / `title` / `problems` /
 * `details` / `requestUrl`). The translation of a thrown ky/ezcap error into
 * the appropriate subclass lives in `internal/mapError.ts`, kept apart so
 * the classes here load with no runtime dependency.
 */
import type { Problem } from '@interop/storage-core'

/**
 * Structured fields attached to a `PwsError`, sourced from the server's
 * `application/problem+json` response body.
 */
export interface PwsErrorOptions {
  status?: number
  /**
   * The problem-kind URI from the response body's `type` (e.g.
   * `https://w3id.org/pws#quota-exceeded`), when the server sent one.
   */
  type?: string
  title?: string
  /**
   * The body's `errors` entries as sent: each occurrence's `detail` with its
   * optional JSON `pointer` into the request body (e.g. `#/checkpoint`).
   */
  problems?: Problem[]
  /**
   * The `detail` strings of `problems`, in order, for callers that only need
   * the prose.
   */
  details?: string[]
  requestUrl?: string
  cause?: unknown
}

/**
 * Base class for all errors thrown by the high-level client methods.
 */
export class PwsError extends Error {
  status?: number
  type?: string
  title?: string
  problems?: Problem[]
  details?: string[]
  requestUrl?: string

  constructor(message: string, options: PwsErrorOptions = {}) {
    const { status, type, title, problems, details, requestUrl, cause } =
      options
    super(message, cause !== undefined ? { cause } : undefined)
    this.name = 'PwsError'
    this.status = status
    this.type = type
    this.title = title
    this.problems = problems
    this.details = details
    this.requestUrl = requestUrl
  }
}

/**
 * The target was not found -- or it exists but is not visible to the caller.
 * PWS returns 404 for both not-found and unauthorized, so a `NotFoundError`
 * means "not visible to you" rather than strictly "does not exist".
 */
export class NotFoundError extends PwsError {
  override name = 'NotFoundError'
}

/**
 * The invocation was refused because a capability in its delegation chain
 * has been revoked (`capability-revoked`). Still a 404 on the wire, and still
 * a `NotFoundError`, since the server keeps the merged not-found status for
 * every denial; the `name` is the one signal a consumer matches across
 * package copies. The server sends it only to a caller whose request
 * signature and chain verified, so it always means "your grant was revoked".
 */
export class CapabilityRevokedError extends NotFoundError {
  override name = 'CapabilityRevokedError'
}

/**
 * The invocation was refused because the invoked capability, or one in its
 * delegation chain, has expired (`capability-expired`). Same terms as
 * `CapabilityRevokedError`: a 404 and a `NotFoundError`, told apart by name.
 */
export class CapabilityExpiredError extends NotFoundError {
  override name = 'CapabilityExpiredError'
}

/**
 * A Collection Metadata write was refused before it was sent, because the
 * handle's delegated capability does not target the Space URL. The server
 * admits that write under a root invocation, or under a delegated capability
 * whose target is exactly the Space's canonical URL. It answers any narrower
 * grant with the masked 404. That makes this a `NotFoundError`, told apart by
 * `name`, so a caller can separate a grant that is too narrow from a
 * Collection that is absent.
 */
export class SpaceGrantRequiredError extends NotFoundError {
  override name = 'SpaceGrantRequiredError'
}

/**
 * The request was malformed or rejected as invalid (HTTP 400), or well-formed
 * but unprocessable (HTTP 422, e.g. `encryption-scheme-mismatch`).
 */
export class ValidationError extends PwsError {
  override name = 'ValidationError'
}

/**
 * A revocation was refused because the capability is already revoked
 * (`capability-already-revoked`). Still a 400 on the wire, and still a
 * `ValidationError`, so a caller that treats every revocation-route 400 as a
 * refusal keeps doing so; the `name` is the one signal a consumer matches
 * across package copies. Catch this name alone to make revoking twice a
 * no-op without also swallowing a tampered, expired, or foreign-rooted
 * capability, which the server denies with a masked `NotFoundError`.
 */
export class AlreadyRevokedError extends ValidationError {
  override name = 'AlreadyRevokedError'
}

/**
 * Authorization headers were missing or could not be verified (HTTP 401), or
 * the caller is authenticated but not permitted to act on the target (HTTP
 * 403).
 */
export class AuthRequiredError extends PwsError {
  override name = 'AuthRequiredError'
}

/**
 * The endpoint exists in the spec but is not yet implemented by the server
 * (HTTP 501).
 */
export class NotImplementedError extends PwsError {
  override name = 'NotImplementedError'
}

/**
 * A client-side, fail-closed affordance gate: the operation cannot be carried
 * out as asked (a guarded write whose read returned no `ETag` validator, a
 * `DocCipher` built with no route to a chunked document's chunk resources, a
 * transport method the EDV-over-PWS profile does not define). Raised before any
 * request is sent, so it carries no HTTP status. A server that does not
 * implement an optional part of the protocol answers `501`
 * (`NotImplementedError`) instead; this is the client refusing on its own.
 */
export class NotSupportedError extends PwsError {
  override name = 'NotSupportedError'
}

/**
 * A grant with a caveat was refused before it was signed, because the server
 * that answers the grant's target does not claim to enforce the caveat. Its
 * authorization profile entry carries no `zcapCaveats` member, or the member
 * does not list the caveat's `type`. A server that ignores caveats would
 * treat the grant as an unrestricted one, so none is issued. Still a
 * `NotSupportedError`, and raised before any capability is signed.
 */
export class CaveatNotSupportedError extends NotSupportedError {
  override name = 'CaveatNotSupportedError'
}

/**
 * A capability's DID URL invocation target could not be dereferenced to the
 * URL it names. Raised by the dereferencer of the `./did-url` entry before
 * any request is signed, so it carries no HTTP status. The causes are a
 * target that is not a `did:webvh` DID URL, one with a fragment or no path, a
 * DID that does not resolve, a path no `PathHandler` service of the DID
 * document matches, and a result that is not an https URL in canonical form. The underlying error, when there is one, is the `cause`.
 *
 * Also raised for a request from a handle that carries a DID URL grant, when
 * the request URL or the grant's dereferenced target is not under the URL the
 * grant's root dereferences to. A handle built before the Space moved is the
 * usual case, and `fromCapability()` builds one at the new location. A
 * handle opened with `fromDidUrl()` is refused the same way, once its request
 * URL is not under the URL the Space's DID URL dereferences to.
 */
export class TargetDereferenceError extends PwsError {
  override name = 'TargetDereferenceError'
}

/**
 * The server speaks no version of the PWS specification, or of the zCap
 * authorization profile, this client understands, so the client stops rather
 * than guess a URL layout. Raised by service discovery before the first signed
 * request when the server's responses carry no `rel="service"` link (a server
 * that predates v0.5), when the service description is not valid JSON or
 * lacks `url` or `specs`, or when no version entry under the PWS
 * specification identifier, or under the authorization profile's, names a
 * version this client understands. Not a transient failure: retrying against
 * the same server gives the same answer.
 */
export class IncompatibleServerError extends PwsError {
  override name = 'IncompatibleServerError'
}

/**
 * A client-supplied id or backend conflicts with existing state (HTTP 409):
 * `id-conflict` (the id already exists), `reserved-id` (the id collides with a
 * reserved path segment), or `unsupported-backend` (the backend id is not in
 * the space's available list). Also the immutability and replica refusals:
 * `backend-immutable`, `encryption-immutable`, `encryption-history-log-governed`,
 * `revisions-immutable`, `resource-immutable`, and `replica-refused`. The
 * specific kind is on the `type` URI.
 */
export class ConflictError extends PwsError {
  override name = 'ConflictError'
}

/**
 * A conditional write's precondition evaluated false (HTTP 412): an `ifMatch`
 * ETag did not match the Resource's current version (a lost-update conflict), or
 * an `ifNoneMatch` create-if-absent target already exists. Recover by re-reading
 * the current Resource (its new `etag`), re-applying the change, and retrying.
 * Distinct from `ConflictError` (409), which is the header-less id/backend
 * conflict family.
 */
export class PreconditionFailedError extends PwsError {
  override name = 'PreconditionFailedError'
}

/**
 * A single upload exceeded the target backend's `maxUploadBytes` constraint
 * (HTTP 413). Unlike `QuotaExceededError`, this is per-request -- a smaller
 * upload may still succeed.
 */
export class PayloadTooLargeError extends PwsError {
  override name = 'PayloadTooLargeError'
}

/**
 * A write was rejected because the target backend's storage quota is exhausted
 * (HTTP 507). This is a client-actionable storage-full condition, not a server
 * fault.
 */
export class QuotaExceededError extends PwsError {
  override name = 'QuotaExceededError'
}

/**
 * A client-side, fail-closed encryption error: a collection is declared
 * encrypted (by a per-handle override or its `encryption` descriptor) but this
 * client cannot build the codec -- no `encryption` provider is configured, or
 * the keystore holds no keys for the collection (or does not handle its
 * scheme). Raised before any request, so it carries no HTTP status; recover by
 * supplying the collection's keys (your keystore's `resolveKeys`, or a
 * per-handle `encryption` override). Never silently downgrades to plaintext.
 */
export class EncryptionError extends PwsError {
  override name = 'EncryptionError'
}

/**
 * A fail-closed key-epoch error: a reader holds no key for an epoch it needs
 * on a multi-recipient encrypted Collection. Raised on two paths. Building a
 * codec raises it when none of the descriptor's `recipients` entries yield a
 * key for this reader's key-agreement key (it is a recipient of no epoch at
 * all). Decrypt routing raises it when a stored envelope's epoch IS on the
 * descriptor but wraps to no key this reader holds (it was never a recipient
 * of that epoch, or has been removed and the epoch rotated) -- the descriptor
 * is current, so re-reading it cannot help; contrast {@link UnknownEpochError},
 * where it can. A subtype of {@link EncryptionError}, so existing
 * `catch (EncryptionError)` fail-closed handling still catches it.
 *
 * This is the **read** axis only. It says nothing about **pull**: the reader may
 * still be served the ciphertext by the server (a separate zcap decision) and
 * may still hold earlier epochs' keys for resources written before it was
 * removed -- rotation is prospective and never claws back what a reader can
 * already decrypt.
 */
export class KeyUnwrapError extends EncryptionError {
  override name = 'KeyUnwrapError'
}

/**
 * A fail-closed integrity error: a stored EDV envelope this reader DOES hold a
 * key for failed to authenticate on decrypt -- its AEAD tag did not verify, so
 * the ciphertext is corrupt or has been tampered with -- or a descriptor
 * recipient entry addressed to this reader (its `kid` is this reader's own key
 * id) failed its AES-KW integrity check, or a stored body does not verify
 * against the resource id it was read under (an envelope bound to another
 * resource, or a content-addressed document whose content id differs from its
 * resource id). Distinct from
 * {@link KeyUnwrapError}: that is the read/membership axis ("no key for this
 * epoch"), whereas this is a data-integrity failure by a legitimate recipient.
 * A subtype of {@link EncryptionError}, so existing `catch (EncryptionError)`
 * fail-closed handling still catches it, but a security-conscious caller can
 * `instanceof IntegrityError` to tell tampering apart from an authorization
 * problem. Raised client-side before/independent of any HTTP status.
 */
export class IntegrityError extends EncryptionError {
  override name = 'IntegrityError'
}

/**
 * A decrypt was attempted on an encrypt-only cipher. Raised by the cipher
 * `createEdvEncryptOnlyDocCipher` builds, which holds no key-agreement secret
 * at all: it seals writes to the descriptor's current epoch public key (the
 * epoch id IS the epoch key's did:key) and can never open anything. Its own
 * class so a caller that wired an encrypt-only cipher into a read path gets a
 * wiring signal, not a key-material failure; a subtype of
 * {@link EncryptionError}, so fail-closed handling still catches it. Matched
 * by `err.name` where the seam may resolve to another copy of this package.
 */
export class EncryptOnlyCipherError extends EncryptionError {
  override name = 'EncryptOnlyCipherError'
}

/**
 * A write was attempted through a codec or cipher whose reader is not a
 * recipient of the descriptor's current key epoch. The reader is still named
 * in one or more older epochs, so it keeps reading the resources written
 * under them. It holds no key for the current epoch, so anything it wrote
 * there it could not read back, and an update that opens the prior envelope
 * would fail later with a decrypt error. The write is refused instead, before
 * any request is sent. Only writes that encrypt are refused. A delete, a
 * policy write or a plaintext configuration write seals nothing and is
 * governed by the capability alone. Recover by having a current recipient
 * re-add this reader with `addRecipient`. A Collection or Resource handle
 * drops its codec on the refusal and re-reads the descriptor on its next
 * operation. A cipher from `createEdvDocCipher` is rebuilt by the caller from
 * the re-read descriptor, and one from `createRefreshingEdvDocCipher`
 * re-reads it once on its own. Match it across an injected cipher seam with
 * `isNotCurrentRecipientError`. A writer that holds no key-agreement key at all is a
 * different role with its own build (`createEdvEncryptOnlyDocCipher`). A
 * subtype of {@link EncryptionError}, so fail-closed handling still catches
 * it. Raised client-side, so it carries no HTTP status.
 */
export class NotCurrentRecipientError extends EncryptionError {
  override name = 'NotCurrentRecipientError'
}

/**
 * A fail-closed descriptor-acquisition error: a fetched encryption descriptor
 * declares a governing log (it carries `history`), but the source that served
 * it does not verify that log (it does not declare `verifiesHistory`). The
 * served descriptor is a non-authoritative projection. Adopting it unverified
 * would let a host seal every later write to an epoch it minted. Also raised
 * under `requireGoverned` for any source that does not declare
 * `verifiesHistory`, before the source is asked. Recover by acquiring through
 * a log-governed source, such as wallet-core's `logGovernedDescriptorSource`.
 * Raised client-side, before anything is cached, so it carries no HTTP status.
 * A subtype of {@link EncryptionError}, so existing `catch (EncryptionError)`
 * fail-closed handling still catches it.
 */
export class UnverifiedDescriptorError extends EncryptionError {
  override name = 'UnverifiedDescriptorError'
}

/**
 * The replication-port signal for a rejected conditional write (HTTP 412): an
 * `ifMatch` ETag did not match (a lost-update conflict) or an `ifNoneMatch`
 * create-if-absent target already exists. Thrown by a `PwsSyncPort`
 * (`@interop/pws-client/sync`) so a push loop can catch exactly the conflict
 * signal and re-read-and-reconcile, letting every other error propagate to its
 * backoff. A subtype of {@link PreconditionFailedError}, so a caller that
 * already handles 412 via `instanceof PreconditionFailedError` still catches it.
 */
export class PwsSyncConflictError extends PreconditionFailedError {
  constructor(
    message = 'PWS conditional write precondition failed.',
    options: PwsErrorOptions = {}
  ) {
    super(message, { ...options, status: options.status ?? 412 })
    this.name = 'PwsSyncConflictError'
  }
}

/**
 * The replication-port signal for a delete or a metadata write whose target
 * resource is absent (HTTP 404). For a delete this is a settled outcome
 * (already gone, or the write never reached the server); for a metadata write
 * it is a race with a remote delete. Neither is a conflict, so a `PwsSyncPort`
 * (`@interop/pws-client/sync`) raises this distinct type rather than
 * {@link PwsSyncConflictError}. A subtype of {@link NotFoundError}.
 */
export class PwsSyncNotFoundError extends NotFoundError {
  constructor(
    message = 'PWS resource not found.',
    options: PwsErrorOptions = {}
  ) {
    super(message, { ...options, status: options.status ?? 404 })
    this.name = 'PwsSyncNotFoundError'
  }
}

/**
 * The replication-port signal for a request a PWS server refused on
 * authorization grounds: `401` (no verifiable invocation), `403` (authenticated
 * but not permitted), or the `404` a server returns when it MASKS an
 * authorization failure as "not found" so an unauthorized caller cannot probe
 * which resources exist. Carries the originating HTTP `status` so a caller can
 * tell the three apart.
 *
 * Opt-in: a `PwsSyncPort` raises it only when built with `mapAuthErrors: true`
 * (`@interop/pws-client/sync`), because the `404` reading is safe exactly when
 * the invoked Space and Collection are known to exist -- then a `404` can only
 * mean the invocation itself was rejected, i.e. the grant expired or was
 * revoked. A subtype of {@link AuthRequiredError}, so a caller that already
 * handles 401/403 via `instanceof AuthRequiredError` still catches it.
 */
export class PwsSyncAuthError extends AuthRequiredError {
  constructor(status: number, options: PwsErrorOptions = {}) {
    super(`PWS storage access denied (HTTP ${status}).`, {
      ...options,
      status
    })
    this.name = 'PwsSyncAuthError'
  }
}

/**
 * The replication-port signal for a `changes` pull whose checkpoint the server
 * did not issue (HTTP 400, `invalid-request-body` at `#/checkpoint`): a
 * checkpoint stored against another server, or one from a retired layout. A
 * `PwsSyncPort` (`@interop/pws-client/sync`) raises it from `query` so a pull
 * loop can restart the feed from the beginning rather than retry a request
 * the server will keep refusing. A 400 of the same kind that points elsewhere
 * stays a plain {@link ValidationError}, of which this is a subtype.
 */
export class PwsSyncCheckpointError extends ValidationError {
  constructor(
    message = 'PWS changes checkpoint not issued by this server.',
    options: PwsErrorOptions = {}
  ) {
    super(message, { ...options, status: options.status ?? 400 })
    this.name = 'PwsSyncCheckpointError'
  }
}

/**
 * The server encountered an internal fault (HTTP 5xx).
 */
export class PwsServerError extends PwsError {
  override name = 'PwsServerError'
}

/**
 * Thrown on decrypt when a stored envelope names JWE recipient (`kid`) ids
 * whose epochs the Collection Metadata object does not list at all. It signals
 * that the caller's cached descriptor may be stale and should be re-read
 * before retrying: an epoch rotation emits no change-feed entry, so a codec
 * built from a pre-rotation descriptor meets envelopes stamped with a newer
 * epoch it has never seen. Carries the `collectionId` to refresh and the
 * unroutable `kids` as own properties, so a consumer that matched by name
 * (`isUnknownEpochError`) reads them rather than parsing the message.
 *
 * Distinct from {@link KeyUnwrapError}: when the descriptor DOES list the
 * envelope's epoch but this reader holds no key for it (it was never a
 * recipient of that epoch, or it was removed and the epoch rotated), decrypt
 * raises `KeyUnwrapError` instead -- the descriptor is current and re-reading
 * it cannot help. Raised client-side, so it carries no HTTP status; a subtype
 * of {@link PwsError} so `mapError` passes it through unchanged and a
 * `catch (PwsError)` sees it beside the rest.
 */
export class UnknownEpochError extends PwsError {
  readonly collectionId: string
  readonly kids: string[]

  constructor({
    collectionId,
    kids,
    cause
  }: {
    collectionId: string
    kids: string[]
    cause?: unknown
  }) {
    super(
      `Cannot decrypt a resource in collection "${collectionId}": its ` +
        `envelope names recipient key id(s) ` +
        `[${cleanText(kids.join(', '), MAX_TEXT_LENGTH)}] whose key ` +
        'epoch is not on the Collection Metadata object this reader holds. ' +
        'The cached descriptor may be stale (an epoch rotation emits no ' +
        'change-feed entry); re-read it and rebuild the cipher.',
      { cause }
    )
    this.name = 'UnknownEpochError'
    this.collectionId = collectionId
    this.kids = [...kids]
  }
}

// Client-side hygiene limit on a server-supplied string carried into an error.
export const MAX_TEXT_LENGTH = 1024

/**
 * Normalizes an untrusted string for display: strips C0 and C1 control
 * characters and truncates to `maxLength`.
 *
 * @param value {unknown}   the untrusted value
 * @param maxLength {number}   the longest string to keep
 * @returns {string | undefined}   `undefined` when `value` is not a string
 */
export function cleanText(
  value: unknown,
  maxLength: number
): string | undefined {
  if (typeof value !== 'string') {
    return undefined
  }
  return value.replace(/\p{Cc}/gu, '').slice(0, maxLength)
}

/**
 * Reads the HTTP status from a raw ky/ezcap error, checking both the flat
 * `status` and the nested `response.status` shapes.
 *
 * @param err {unknown}   the caught error
 * @returns {number | undefined}
 */
export function httpStatus(err: unknown): number | undefined {
  const raw = err as { status?: number; response?: { status?: number } }
  return raw?.status ?? raw?.response?.status
}

/**
 * Whether an error is a denied invocation: a 401 or 403
 * ({@link AuthRequiredError}), or the 404 PWS answers an unauthorized caller
 * with ({@link NotFoundError}, including its named `CapabilityRevokedError`,
 * `CapabilityExpiredError` and `SpaceGrantRequiredError` forms). A missing
 * target and a denied one are indistinguishable on the wire, so a caller for
 * whom the difference matters settles it with a request whose target is known
 * to exist. Matches by class and by `name`, so an error from another copy of
 * this package classifies too.
 *
 * @param err {unknown}   the caught error
 * @returns {boolean}
 */
export function isDenialError(err: unknown): boolean {
  if (err instanceof AuthRequiredError || err instanceof NotFoundError) {
    return true
  }
  // By name as well, so a tree resolving two copies of this package still
  // classifies the other copy's errors (the `isSync*` predicates do the same).
  const name = (err as { name?: unknown } | null)?.name
  return typeof name === 'string' && DENIAL_ERROR_NAMES.has(name)
}

const DENIAL_ERROR_NAMES = new Set([
  'AuthRequiredError',
  'NotFoundError',
  'CapabilityRevokedError',
  'CapabilityExpiredError',
  'SpaceGrantRequiredError',
  'PwsSyncAuthError',
  'PwsSyncNotFoundError'
])

/**
 * Normalizes an unknown caught value into a display string: the `Error`'s
 * `message` when it is one, else its `String(...)` coercion. The companion to
 * {@link httpStatus} for the "log or surface what went wrong" half of a catch
 * block.
 *
 * @param err {unknown}   the caught error
 * @returns {string}
 */
export function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}

/**
 * Refuses a `DocCipher.decrypt` call that carries no resource id. Both
 * built-in ciphers verify the stored body against that id, and a missing one
 * would silently skip the check.
 *
 * @param options {object}
 * @param options.id {string}   the resource id the replica read the body under
 * @param options.collectionId {string}   labels the error
 */
export function requireResourceId({
  id,
  collectionId
}: {
  id: string
  collectionId: string
}): void {
  if (typeof id !== 'string' || id === '') {
    throw new ValidationError(
      `Cannot decrypt a resource of collection "${collectionId}" without its ` +
        'resource id: pass the id the replica read it under, so the stored ' +
        'body can be verified against it.'
    )
  }
}
