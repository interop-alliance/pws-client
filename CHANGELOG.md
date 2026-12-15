# @interop/pws-client Changelog

## 0.113.1 - 2026-12-14

### Changed

- Update to latest data-integrity-core and related deps.

## 0.113.0 - 2026-12-13

### Added

- `GrantOptions.caveats`, an array of `ICaveat` objects. Every `grant()`
  (`pws.grant`, `Space.grant`, `Collection.grant`, `Resource.grant`) passes it
  to ezcap, so the minted capability carries a `caveat` member. A re-delegation
  takes no option, since a caveat on the parent binds every capability beneath
  it.
- `OWN_RESOURCES_ONLY_CAVEAT`, a frozen `{ type: 'OwnResourcesOnly' }`, and the
  `ICaveat` type. A grant carrying it reaches only the Resources whose
  `createdBy` lists its delegate, reads included. A guest that reads every
  Resource and changes only its own holds two grants. One allows `GET` without
  the caveat, and the other allows the writes with it.
- `CaveatNotSupportedError`, a `NotSupportedError` subclass. Before it signs a
  grant with caveats, the client reads the service description of the server
  that answers the grant's target. It throws when the authorization profile
  entry has no `zcapCaveats` array or the array does not list a caveat's `type`.
  Nothing is signed.
- A malformed caveat, `caveats` that is not an array, or a grant with caveats
  that names no target, throws `ValidationError`. A grant with caveats from a
  caller-supplied `ZcapClient` is withheld with `NotSupportedError` when its
  proof is not `eddsa-jcs-2022`, or when the signed capability lacks a caveat.

### Changed

- The client speaks zCap authorization profile versions `0.2` and `0.1`, and
  prefers `0.2`. `AuthzProfileVersionEntry` may carry `zcapCaveats`.
- The dev dependency `@interop/web-spaces-server` is `^0.48.0`.

## 0.112.0 - 2026-11-24

### Added

- The `@interop/pws-client/did-url` entry.
  `createTargetDereferencer({ fetch? })` returns a `dereferenceTarget` hook that
  maps a `did:webvh` DID URL capability target, such as
  `did:webvh:<scid>:alice.example/photos/cat.jpg`, to the https URL it names. It
  selects the `PathHandler` service with the longest matching path, and a
  `versionId`, `versionNumber` or `versionTime` selector picks the document
  version. Results are cached per target for `TARGET_CACHE_TTL` (5 minutes).
  Failures are not cached. A target that is not a `did:` URL is returned as is.
- `TargetDereferenceError`, a `PwsError` with no HTTP status and the underlying
  error on `cause`. It is thrown for a target with a fragment, with no path,
  that is not `did:webvh`, whose DID does not resolve, or that no `PathHandler`
  service matches. It is also thrown for a result that is not an https URL (or
  an http URL on a loopback host), that carries a query or fragment, or that a
  URL parser would rewrite, such as a path with a dot segment. It is exported
  from the main entry and from `./did-url`.
- A `dereferenceTarget` option on the `PwsClient` constructor,
  `PwsClient.fromSigner` and `PwsClient.forSpace`, and the `DereferenceTarget`
  type. The hook is passed to ezcap on every signed request and is called only
  when the client meets a DID URL. When it is omitted, the client loads
  `./did-url` with a dynamic `import()` on first need, so a build that passes
  its own hook keeps the DID library out of its main bundle.
- A delegate can use a grant in DID URL form. `fromCapability()` dereferences
  the DID URL of the chain's root to find the Space, and the grant's own DID URL
  to find what the handle addresses. The handles check each request URL against
  the dereferenced target. A grant on the Space in DID URL form may write
  Collection metadata. A failure of a caller's `dereferenceTarget` hook is
  wrapped in `TargetDereferenceError`. A handle keeps the https URLs it was
  built with. Once the Space has moved, its requests reject with
  `TargetDereferenceError` instead of reading as absent, and `fromCapability()`
  called again returns a handle at the new location.
- A `didUrl` option on `PwsClient.space()` and `PwsClient.spaceAt()`, the
  Space's root DID URL, such as `did:webvh:<scid>:alice.example/`. It must end
  in `/` and carry no selector and no fragment, or the call throws
  `ValidationError`. `grant()` on that Space handle, and on the Collection and
  Resource handles reached from it, issues the grant in DID URL form. The chain
  roots in `urn:zcap:root:<encoded didUrl>`, and the link targets `didUrl` plus
  the handle's path. Before signing, the client checks that the server lists
  `did-url-targets` (else `NotSupportedError`, with no https grant issued in its
  place), that `didUrl` dereferences to the Space, and that the link's DID URL
  dereferences to the URL the grant was asked for (else `ValidationError`). An
  explicit `target` may be a DID URL at or beneath `didUrl`. `didUrl` does not
  apply to a re-delegation.
- The `did-url-targets` check asks the server the Space is on. When that is not
  the client's own server, the client discovers it from the Space URL, or from
  the URL a parent capability's target dereferences to (a `HEAD` for the
  `service` link, then the service description). It keeps the result per probed
  URL until `service({ refresh: true })`. A failed discovery is not kept.
- Re-delegation under a parent capability whose target is a DID URL issues a
  DID-form link. This covers `grant()` on a handle built by `fromCapability()`
  from a DID-form grant, and `pws.grant({ capability, target })`. An https
  target is translated and checked by dereferencing before signing. A target
  outside the parent, or with a query or fragment the parent does not carry,
  throws `ValidationError`. A server without `did-url-targets` throws
  `NotSupportedError`.
- `resource.grant(options)`, with the target prefilled with the Resource URL.
- `ServiceInfo.entries`, the chosen version entries keyed by specification
  identifier. `info.entries[PWS_SPEC_ID]` is the same object as `info.entry`.
  `info.entries[AUTHZ_PROFILE_SPEC_ID]` is an `AuthzProfileVersionEntry` with
  `version` and, when the server lists them, `signatureAlgorithms`,
  `zcapCryptosuites` and `features`. A companion specification (encrypted
  collections, replication, the client annex, the wallet profile) has an entry
  when the server lists it at version `0.1`. A companion is optional, so a
  server that lists none is still accepted. A companion entry with a malformed
  `features` is treated as absent.
- The spec identifier constants `PWS_SPEC_ID`, `AUTHZ_PROFILE_SPEC_ID`,
  `ENCRYPTED_COLLECTIONS_SPEC_ID`, `CLIENT_ANNEX_SPEC_ID`, `REPLICATION_SPEC_ID`
  and `WALLET_PROFILE_SPEC_ID`, and the `AuthzProfileVersionEntry` type, are
  exported from the main entry.
- `pws.fromDidUrl(didUrl, { spaceDidUrl?, capability?, encryption? })` opens a
  Space, Collection or Resource handle on a `did:webvh` DID URL. A DID URL
  deeper than the Space needs `spaceDidUrl`, the Space's root DID URL. The
  handle issues DID-form grants. Before each request it dereferences the root
  DID URL again. If the Space has moved, the request rejects with
  `TargetDereferenceError` without being sent.
- `pws.request({ url })` accepts a `did:webvh` DID URL as `url`. It is
  dereferenced through the `dereferenceTarget` hook, and a `versionId`,
  `versionNumber` or `versionTime` selector is accepted.

### Changed

- The `TargetDereferenceError` message for a DID URL says `The DID URL "..."`
  where it said `The capability target "..."`.
- `pws.revoke()` dereferences a DID URL chain root to find the Space, so it
  accepts a grant in DID URL form. It used to throw `ValidationError` for one.
  `space.revoke()` is unchanged.
- **BREAKING**: `PwsClient.fromCapability()` is async and returns a promise of
  the handle, for every grant. An https grant still resolves with no request.
  What it threw as `ValidationError` is now a rejection.
- Bump `@interop/ezcap` to `^7.9.0`, `@interop/zcap` to `^12.3.0` and
  `@interop/storage-core` to `^0.47.0`. Add `@interop/did-method-webvh`
  `^5.22.0` as a direct dependency.
- **BREAKING**: service discovery now selects a version under the zCap
  authorization profile key `https://w3id.org/pws/authz-profile` as well as
  `https://w3id.org/pws`. A server that lists no profile entry at version `0.1`
  is refused with `IncompatibleServerError`. The server must run a
  web-spaces-server that lists the profile entry.
- **BREAKING**: `info.hasFeature({ spec, feature })` replaces
  `info.hasFeature(token)`. It answers whether the chosen entry of `spec` lists
  `feature`. It answers `false` for a `spec` with no chosen entry, which is a
  companion the server does not list at a version the client speaks, or a
  specification the client does not know.
- **BREAKING**: `discoverService` refuses a probe that was redirected to another
  origin, and a `rel="service"` link that names another origin than the probed
  URL. It sends no `GET` in either case. `readServiceDescription` does not
  follow a redirect. Both reject with `IncompatibleServerError`. This covers
  `forSpace` clients and the discovery of another server for a grant in DID URL
  form.
- **BREAKING**: `ServiceInfo.features` is removed. Read the tokens from
  `info.entry.features` or `info.entries[...].features`. Each is `undefined`
  when the server lists none, where `info.features` was an empty array.

## 0.111.0 - 2026-11-21

### Added

- `SpaceGrantRequiredError`, a `NotFoundError` told apart by `name`. It is
  thrown when a Collection Metadata write is refused because the handle's
  delegated capability does not target the Space URL. `isDenialError` matches
  it.

### Changed

- A Collection Metadata write (`configure`, `replaceDescription`, `setMeta`,
  `setName`, `setTags`, `declareIndex`, `declareIndexes`) under a delegated
  capability that does not target the Space URL now throws
  `SpaceGrantRequiredError` before the request is sent. The write used to go out
  and return a bare `NotFoundError` from the server's masked 404. A handle with
  no capability or a root capability is not checked.

## 0.110.0 - 2026-11-20

### Changed

- **BREAKING**: `createdBy` is a list of DIDs, following
  `@interop/storage-core@0.46.0`. `describe()` on a Space and a Collection and
  `meta()` on a Collection and a Resource type it as `IDID[]`, as do the
  `changes` feed documents and the sync `WireDoc`, `MasterState` and `WriteAck`.
  A delegated create lists the controller of each delegated capability in the
  chain, root end first and the invoker last. A root create lists the invoker
  alone.
- The sync port copies `createdBy` onto a write ack, a feed document and a
  `MasterState` only when it is a non-empty array of DIDs. A single DID string
  is dropped. The check is `isCreatedBy` from `@interop/storage-core@0.46.1`,
  re-exported from the `sync` entry.
- `describe()`, `meta()`, `changes()` and `documents()` apply the same check.
  They leave `createdBy` off the result when the server serves anything else.
- A server that still serves `createdBy` as a single DID string reads as having
  recorded none. `@interop/web-spaces-server` serves the list from 0.46.1.
- **BREAKING**: Bump `@interop/zcap` to `^12.0.0`. A capability with an
  unsupported or malformed `caveat`, or with a property name that contains `:`
  or starts with `@`, is refused.
- Bump `@interop/ezcap` to `^7.6.0` and `@interop/data-integrity-core` to
  `^8.12.0`.

## 0.109.0 - 2026-11-12

### Changed

- **BREAKING**: A reader that is named in older key epochs and not in
  `currentEpoch` no longer encrypts. A write that seals through its Collection
  or Resource handle, EDV codec or doc cipher throws the new
  `NotCurrentRecipientError` (an `EncryptionError`) before any request is sent.
  That covers `add`, `put`, `setMeta`, `setName`, `setTags`, `declareIndex`,
  `declareIndexes`, `encrypt` and `encryptUpdate`. It used to seal the document
  to the current epoch's public key, which it could not read back. Its reads of
  the epochs that name it are unchanged.
- Writes that seal nothing are not refused: `resource.delete()`,
  `collection.delete()`, a plaintext `configure({ name })`, `setPolicy()` and
  `putHistoryLog()`. The capability alone governs them.
- A refusal drops the handle's cached codec, so a reader re-added with
  `addRecipient` writes again through the same handle. A `createEdvDocCipher`
  cipher must be rebuilt. A `createRefreshingEdvDocCipher` cipher re-acquires
  the descriptor and retries once per instance on a refused `encrypt` or
  `encryptUpdate`.
- A scheme-changing `configure({ encryption })` by a caller the incoming
  descriptor's current epoch does not name throws `NotCurrentRecipientError` and
  sends no write. It would otherwise have dropped the stored name and tags.
- **BREAKING**: `ResolvedEpochKeys.writeKey` is `null` for such a reader, and
  the `EdvCodec` constructor's `keyAgreementKey` accepts `null`.
- **BREAKING**: `ResolvedEpochKeys.namedInWriteEpoch` is removed. Check
  `writeKey === null` to detect a reader rotated off the current epoch.
- `createEdvEncryptOnlyDocCipher` and `encryptOnlyEdvCodec` are unchanged and
  still seal to `currentEpoch`.

### Added

- `NotCurrentRecipientError`, exported from the package root and the `./edv`,
  `./edv/core` and `./edv/cipher` subpaths.
- `isNotCurrentRecipientError`, exported from `./sync` and `./edv` beside
  `isKeyUnwrapError`.
- `ResourceCodec.assertWritable()`, an optional member the write paths call
  before their first request.

## 0.108.0 - 2026-11-12

### Changed

- **BREAKING**: A signed `HEAD` request names the `GET` capability action. The
  action vocabulary is `GET`, `POST`, `PUT` and `DELETE`, and a `GET` grant
  covers `HEAD`. A server that expects the `HEAD` action refuses these requests.
  `pws.request()` still signs an explicit `action` as given.
- The README, JSDoc and ARCHITECTURE.md no longer list `HEAD` as an action. A
  replica's pull capability is described as a `GET` grant.

## 0.107.0 - 2026-11-12

### Changed

- **BREAKING**: `ensureSpaceAndCollection` with `encryption: 'edv'` over an
  existing Collection that has no encryption descriptor throws a
  `ValidationError`. It no longer adds the descriptor in place, since
  `encryption` is creation-only on the server. The way forward is a new
  Collection with the Resources copied into it, or `encryption: 'governed'` when
  the Collection is a governed one whose history log is not created yet.
- **BREAKING**: `ensureSpaceAndCollection` throws `ValidationError` for every
  mode that differs from the standing Collection's. `'plaintext'` over an
  encrypted Collection and `'edv'` over a governed one used to resolve
  `{ created: false }`.
- The README and the `configure` JSDoc describe `encryption` as creation-only.
  The README no longer suggests declaring it on a pre-descriptor vault.

## 0.106.0 - 2026-10-30

### Added

- `./paths` exports `spacePolicyUrl`, `collectionPolicyUrl`,
  `resourcePolicyUrl`, `spaceLinksetUrl`, `collectionLinksetUrl`,
  `spaceBackendsUrl`, `collectionBackendUrl`, `spaceQuotasUrl`,
  `collectionQuotaUrl`, `spaceExportUrl`, `spaceImportUrl`, `resourceChunkUrl`
  and `resourceChunksUrl`.

### Changed

- `resourceChunkUrl` throws a `ValidationError` on a `chunkIndex` that is not a
  non-negative integer.

## 0.105.0 - 2026-10-30

### Changed

- **BREAKING**: `EPOCH_CONFIGURATION_STATE_TYPE` is now `PwsEpochConfiguration`
  (previously `WasEpochConfiguration`). A log head carrying the old value is
  refused, so existing roster and collection descriptor logs stop reading and no
  append can land on them. A wallet with an old roster log has its session
  refused. Such an account is re-provisioned. This reverses the 0.104.0 entry
  that kept the old value as permanent.

### Fixed

- `seal()`, an adopting `create()`, and a `replace()` read-back on the
  log-governed descriptor store refuse a head of another state type, as `read()`
  does. `seal()` previously appended to such a log and reported it as sealed.
- The state-type refusal message says a log written by an older client is
  refused the same way as a foreign one.

## 0.104.0 - 2026-10-30

### Changed

- **BREAKING**: Rename the package from `@interop/was-client` to
  `@interop/pws-client`, following the spec's rename to Portable Web Spaces.
- **BREAKING**: Rename the `Was*` public API to `Pws*`: `PwsClient`,
  `PwsTransport`, `pwsTransportFactory`, `pwsDescriptorSource`,
  `createPwsSyncPort`, `PwsSyncPort`, `PwsError`, `PwsServerError`, and the
  `PwsSync*Error` classes. The errors' `name` strings change with them, so
  name-based matching needs the new values. The `was` option on the seams that
  take a client is now `pws`.
- **BREAKING**: Encrypted envelopes bind the `pws` JWE protected-header
  parameter (previously `was`), as the Encrypted Collections profile specifies.
  Decrypt refuses envelopes written by earlier versions.
- The default Space name in `ensureSpace` provisioning is `PWS Space`.
- The `WasEpochConfiguration` state type is unchanged. It is a permanent wire
  constant of the PWS and Encrypted Collections specs.

## 0.103.0 - 2026-10-30

### Added

- `@interop/was-client/paths/layout`: the dependency-free part of `./paths`
  (`canonicalBaseServerUrl`, `serviceDescriptionUrl`, `spacesRepositoryUrl`,
  `spaceUrlById`, `baseServerUrlOf`, `canonicalSpaceUrl`, `spaceIdOfUrl`,
  `splitCollectionUrl`). Its static closure holds no external package. `./paths`
  re-exports the same functions; its surface is unchanged.

## 0.102.0 - 2026-10-30

### Changed

- A governed descriptor read verifies only the entries added since the log the
  same store instance last verified. `readGovernedEpochConfiguration` takes an
  optional `previous` (its own earlier `verified`); the library resumes from it
  when the served log extends it under a controller view that still carries its
  head version, and verifies in full otherwise. `logGovernedDescriptorStore`
  threads its last verified log through `read()`, the replace read-back (which
  now verifies the one entry it appended), and the seal hint. The seal hint is
  withheld, and a replace reports the port's 412 naming the missing version,
  when the controller view it was verified under is not a prefix of the one
  resolved now. Needs `@interop/vh-resource-log` 0.10.0.
- `scripts/bench-log-verify.mjs` measures a full pass against a resumed one over
  a log of N entries with R wrapped recipients each.
- `canonicalBaseServerUrl` and `canonicalSpaceUrl` refuse a bare trailing `?` or
  `#` (previously accepted and the marker dropped) and a URL carrying userinfo
  (previously rewritten to its origin).

## 0.101.0 - 2026-10-29

### Added

- `space.pauseReplica(replicaId)` and `space.resumeReplica(replicaId)` stop and
  restart a registration's pull loop: a `PUT` of the stored registration at its
  URL with `pausedAt` set or omitted. `replicaStatus()` reads `paused` while it
  is set. The registration keeps its `id` and its checkpoint.
- `space.replaceReplicaCapability(replicaId, capability)` swaps a registration's
  pull capability in place by the same `PUT`, keeping its `id`, its loop and its
  checkpoint.
- The three are compare-and-swaps on the shared loop: read the stored record
  with its `ETag`, write under `If-Match`, rebase on a 412, and surface
  `PreconditionFailedError` only after the attempt limit. A read that served no
  `ETag` is refused with `NotSupportedError`. The masked 404 on the read is
  `NotFoundError`, since a `PUT` there would register a new replica.
- `readData` / `readDataWithEtag` take an optional `expected`, turning a
  bodiless 2xx into `WasServerError` instead of `null`; the replica getters use
  it.
- The `./paths` entry exports `spaceReplicasUrl` and `replicaRegistrationUrl`,
  so a consumer minting a grant on the replicas route gets its target from the
  builder. The grant's `invocationTarget` is the bare `{spaceUrl}replicas` URL,
  with no trailing slash.

### Fixed

- Importing `@interop/was-client/paths` no longer evaluates the transport. The
  root capability grammar now lives apart from the revocation submission, so the
  entry's static closure holds no request module and none of the HTTP packages.
  The import-graph test enforces it.

- `collection.indexes()`, `declareIndex()` and `declareIndexes()` return copies
  of the installed schema (compound `attribute` arrays included), the codec
  installs a copy of what it is handed, and the undeclared schema is minted per
  codec rather than shared, so a caller mutating a result or its own declaration
  array cannot reach the schema any handle blinds and queries by.
- `collection.delete()` drops the memoized codec, so a handle that deletes and
  re-creates a collection under another encryption scheme does not write through
  the stale one. `configure` and `replaceDescription` now drop it after every
  successful write, not only when the body names `encryption`.
- `collection.resourceChanges()` fails with `WasServerError` after `maxPages`
  pages (default 10,000), so a server that keeps advancing the checkpoint
  without ending the feed is no longer walked forever by `documents()` or by the
  sync port's pull.
- The `PreconditionFailedError` for a write by id whose pre-read found nothing
  names both causes of the 412, a concurrent create and an existing document the
  capability cannot read, and leads with re-read and retry. It no longer asserts
  the capabilities cause alone.
- An unsigned public read goes through `@interop/http-client`, the client the
  signed path sends with, so it pre-parses a JSON body into `data`, carries a
  problem+json error body for the typed-error mapping, maps a JSON parse failure
  to `WasError`, and shares the signed path's retry and timeout behavior.
- `isGovernedDescriptor` checks the shape of `history`: a served `null`, string
  or object missing `method` or `resource` is refused with `ValidationError`
  instead of raising a `TypeError` in the log-governed descriptor store, being
  echoed back to the server as a client-written descriptor by `configure`,
  `replaceDescription` or the store's `replace`, or being adopted unverified by
  a plain descriptor source.
- A read whose codec resolution fails cancels the response body instead of
  leaving a non-JSON body (a large blob) unread on an open connection.

### Changed

- The replica methods' docs no longer call the route controller-only: it takes
  the controller's capability or a delegated one whose chain roots in the
  Space's root capability, for `GET`, `POST`, `PUT` and `DELETE`. A delegated
  `POST` may only name a `fromSpace` already registered on the Space. A grant on
  the route is held through `was.space(id, { capability })`, since
  `fromCapability` refuses the reserved `replicas` target. A server that still
  treats the route as controller-only answers a delegated caller with the
  masked 404.

## 0.100.1 - 2026-10-29

### Changed

- Breaking: `new WasClient(...)` and `WasClient.fromSigner(...)` take
  `baseServerUrl`, an absolute http(s) URL with no query or fragment. A missing
  trailing slash is supplied. `serviceUrl` and `spacesUrl` are removed, and so
  are `was.serviceUrl` and `was.spacesUrl`. `was.baseServerUrl` exposes the
  base.
- `was.space(spaceId)` returns, synchronously, for `{base}space/{spaceId}/`.
  `was.spaceAt(url)` is unchanged and does not check a received Space URL
  against the base.
- Breaking: the service description is read with an unsigned `GET` of
  `{base}service`. Its `url` must equal `{base}service` and its `spaces` member,
  when present, `{base}spaces/`. Otherwise `IncompatibleServerError` names both
  values. A supplied `serviceDescription` is checked the same way.
- `createSpace()` posts to `{base}spaces/` and still opens the handle on the
  `Location` of the response.
- New
  `WasClient.forSpace({ spaceUrl, zcapClient | signer, encryption?, serviceDescription? })`
  opens a server that is a single fixed Space with no id and no base server URL.
  The client exposes `was.spaceUrl` and finds the service description with
  `HEAD` and `Link: rel="service"`. `space(id)`, `createSpace()` and
  `listSpaces()` throw `NotSupportedError`.
- New `was.collectionAt(collectionUrl)` opens a Collection by URL. The parent is
  the Space URL and the last segment is the id. A URL whose last segment is not
  in canonical percent-encoded form is refused with `ValidationError`.
- A Space URL whose last segment is a malformed percent escape is refused by
  every handle beneath it, not only by `spaceAt`.
- An origin-root Space URL is valid. `Space.id` is `string | undefined`, and is
  `undefined` at an origin root.
- Breaking: `Collection.spaceId` and `Resource.spaceId` are removed. Use
  `spaceUrl`.
- At an origin-root Space the Collection ids `service`, `spaces` and `space` are
  reserved (`ORIGIN_ROOT_RESERVED_COLLECTION_IDS` from `@interop/storage-core`
  0.42.0). `fromCapability` refuses a target at such a segment as a
  sub-resource.
- `SpaceMetadata.id` is optional (`@interop/storage-core` 0.42.0): a single
  fixed Space is served without an id, so `configure()` and `describe()` no
  longer claim one.
- New `@interop/was-client/paths` exports: `canonicalBaseServerUrl`,
  `serviceDescriptionUrl`, `spacesRepositoryUrl`, `spaceUrlById`,
  `baseServerUrlOf` (the inverse of the three, rejecting any other URL) and
  `splitCollectionUrl`.
- Breaking: the `ServerLocator` type export is removed.

### Fixed

- `@interop/zcap` is a runtime dependency. The built package imports
  `isValidTarget` from it, but it was declared only under `devDependencies`, so
  a consumer resolved whichever `@interop/zcap` its package manager hoisted and
  an older one (11.3.x) failed with a missing-export error at build or import.

## 0.100.0 - 2026-10-28

### Changed

- Breaking: `new WasClient(...)` and `WasClient.fromSigner(...)` take exactly
  one of `serviceUrl` (the service description URL, read with `GET`) or
  `spacesUrl` (the Spaces Repository URL, probed with `HEAD` for the `service`
  link). `serverUrl` is removed, and so are `was.serverUrl` and `was.baseUrl`.
  `was.serviceUrl` and `was.spacesUrl` expose the one given. Giving both or
  neither throws `ValidationError`.
- Breaking: `was.space(spaceId)` is removed. `was.spaceAt(spaceUrl, options)`
  opens a handle on an absolute Space URL.
- Breaking: `was.createSpace()` returns a handle on the `Location` of the create
  response (relative values resolve against the Spaces Repository URL). A
  response without `Location` throws `WasServerError`.
- Handles expose `url`: `Space.url`, `Collection.url` and `Resource.url`.
  `Collection` and `Resource` also expose `spaceUrl`.
- Breaking: `was.request()` takes an absolute `url` only. `path` is removed from
  `RequestInput`.
- Breaking: the `./paths` entry exports URL builders that take a Space URL. The
  replacements are `spaceMetaUrl({ spaceUrl })`,
  `collectionUrl({ spaceUrl, collectionId })`, `collectionMetaUrl`,
  `collectionLogUrl`, `collectionQueryUrl`,
  `resourceUrl({ spaceUrl, collectionId, resourceId })` and `resourceMetaUrl`.
  `parseSpaceTarget` takes `{ spaceUrl, target }`, and `ParsedSpacePath` no
  longer has a `spaceId` member.
- Breaking: `spacePath`, `spaceMeta`, `collectionPath`, `collectionMeta`,
  `collectionLog`, `collectionQuery`, `resourcePath`, `resourceMeta`, `toUrl`,
  `spacesUrl`, `baseUrlOfSpacesUrl`, `parseSpacePath` and
  `parseAbsoluteSpaceTarget` are removed from `./paths`.
- Breaking: `GrantOptions` gains `spaceUrl`. A `was.grant()` with no
  `capability` and no `spaceUrl` is rooted at the target's own root capability.
  With `spaceUrl` it is rooted at that Space, and a `target` outside the Space
  throws `ValidationError`. A `target` naming the Space in its bare (slash-less)
  form is delegated in canonical form. `Space.grant()` and `Collection.grant()`
  fill both from the handle and are unchanged.
- `was.fromCapability()` and `was.revoke()` read the Space off the capability's
  delegation chain root, taking the root's target as the Space URL. A chain that
  starts at no root capability, or at one whose target cannot be a Space URL,
  throws `ValidationError`; the server is the authority on whether the root is a
  Space. The delegation proof is found by its `capabilityChain` wherever it sits
  in a proof set.
- Service discovery no longer refuses a service description whose `spaces`
  member differs from the client's URL. `createSpace()` and `listSpaces()`
  address the `spaces` URL the description names, with its trailing slash
  supplied when missing, and throw `NotSupportedError` when it has none. A
  constructor-supplied `serviceDescription` whose `url` is not the `serviceUrl`
  the client was built from is refused with `IncompatibleServerError`.
- `was.spacesUrl` is stored in canonical container form (trailing slash
  supplied), the form discovery probes and `service().spacesUrl` reports.
- `was.fromCapability()` refuses, with `ValidationError`, a capability whose
  `invocationTarget` is not in canonical form (upper-case host, explicit default
  port), since no request from the resulting handle could invoke it.
- A Space-rooted `was.grant()` is checked against the canonical Space URL, so a
  query-form target on the bare Space (`{space}?x`), which the server refuses,
  is refused with `ValidationError` instead of being delegated. A target whose
  path a URL parser rewrites (a dot segment such as `{space}../other`) is
  refused the same way, since it names a path outside the Space once resolved.
- `Collection.spaceId` and `Resource.spaceId` are computed at construction, so a
  Space URL whose last segment is a malformed percent escape throws
  `ValidationError` where the handle is opened. `WasTransport.spaceUrl` is the
  canonical Space URL.
- Breaking: `spaceId` options become `spaceUrl` in
  `EncryptionProvider.codecFor`, `createEdvEncryption`'s `resolveKeys`,
  `WasTransport` and `wasTransportFactory`, `createEdvDocCipher`,
  `createRefreshingDocCipher`, `wasDescriptorSource`, `ensureSpace`,
  `ensureSpaceAndCollection` and `createWasSyncPort`.
- The integration tier reads `TEST_SERVER_URL` as the service description URL.

### Added

- `readServiceDescription({ serviceUrl })`, exported from the package root.
- `spaceUrlOf(zcap)`, `rootCapabilityTarget(id)`, `canonicalSpaceUrl(url)` and
  `spaceIdOfUrl(url)` on the `./paths` entry.
- The `ServerLocator` type.

## 0.99.1 - 2026-10-27

### Fixed

- Buffered listings (`Collection.list()`, `Space.collections()`,
  `was.publicListCollection()`, `was.listSpaces()`) always report `totalItems`
  as the count of the collected items, instead of passing through the first
  page's value (omitted or stale on a paginating server).
- A listing walk whose followed `next` page is missing or unauthorized, or
  points back at a page already walked, throws `WasServerError` instead of
  returning a silently truncated listing.
- A descriptor recipient entry addressed to this reader (its `kid` is the
  reader's own key id) whose wrapped epoch key fails the AES-KW integrity check
  throws `IntegrityError` instead of `KeyUnwrapError`, from every unwrap site. A
  malformed entry still raises `KeyUnwrapError`. `unwrapEpochSecret` now throws
  for that entry where it returned `null`, so a caller that tests its result for
  `null` must also expect the throw. `IntegrityError` and `isIntegrityError` are
  now also exported from `@interop/was-client/edv`.
- A lazily unwrapped read epoch remembers that `IntegrityError` and raises it
  again on later decrypts without repeating the unwrap.
- `Memo` takes a `retain` predicate naming the rejections it keeps.

## 0.99.0 - 2026-10-27

### Added

- `Resource.put()` on an encrypted collection replaces a stored document through
  the chunked-stream path: a binary over `maxBlobBytes`, or a `ReadableStream`,
  over an existing document is written as a document plus chunk resources
  (`EdvClientCore.update({ doc, stream })`), pinned to the pre-read's `ETag`.
  Before, such a write was refused with `ValidationError`.
- Replacing a chunked encrypted document, with any payload, reaps the chunks the
  new document does not cover once it is stored: every chunk under an inline
  document, those at or past the new count under a chunked one. A small `put()`
  over a chunked document used to strand its chunks, stored and counted against
  quota. Each delete is pinned to the chunk `etag` the listing reports, where
  the server lists one, so a chunk a later writer stored since is left alone;
  the deletes run eight at a time, and a resource another client deleted before
  the reap is nothing to reap. A reap that fails after the document is stored
  surfaces as `EncryptionError` saying the write landed.
- `WasTransport` takes a `baseline` (the pre-read document's id and `ETag`),
  which its first `update` is pinned to, and gains `listChunks` and
  `deleteChunk` over the chunk container and member endpoints. The chunk
  container path is `resourceChunksPath`.

- `Collection.configure()` accepts `ifMatch`, the validator from
  `describeWithEtag()`, for a caller that wants to see a lost race as
  `PreconditionFailedError` rather than have the merge rebased. A pinned
  `configure` on an unreadable Collection is `NotFoundError`, not a create. A
  unit test shows the unconditional form carrying a reader a concurrent
  `addRecipient` escrowed forward on the rebase, instead of dropping the wrapped
  key.
- `WasClient.fromCapability(zcap, options)` takes the handle options the other
  factories take and forwards `options.encryption` to the returned handle. A
  capability-scoped handle on an encryption-capable client was unusable before,
  since it could neither discover the collection's descriptor nor accept the
  override the error advised.
- `mapError` maps the server's `backend-immutable` problem type (a backend
  change on an existing Collection, 409) to `ConflictError`, with the other
  immutability refusals.
- An integration test reads the `changes` feed through `collection.changes()`
  under a GET and HEAD delegation (the derived `GET` form) and shows the same
  grant refused on the `POST` form.
- `GrantOptions.actions` accepts `'HEAD'` (via `@interop/storage-core`'s
  `ActionInput`). The server verifies a `HEAD` request against the `HEAD`
  action, not `GET`, so a read grant that covers a metadata probe can now name
  it without a cast.

### Changed

- Updating an encrypted document whose envelope carries a cleartext `stream`
  member (the cue a chunked write leaves) now opens the pre-read envelope
  (decrypts it and verifies its binding, as a read would), since only the sealed
  `meta.encoding` says whether the stored document's bytes live in chunk
  resources. An envelope without the cue is not opened, so an ordinary update
  pays no key unwrap. The cue is server-controlled, but a server that strips it
  can only strand the prior chunks against quota (deleting the resource removes
  them), and one that adds it costs the write a decrypt.
- A replace through the chunked-stream path that fails partway leaves the
  pending stub in place, where a create deletes it: deleting the stub would turn
  a torn update into a missing resource. The next `put()` at the id replaces the
  stub and reaps its chunks.
- `ChunkedWrite` loses its `guidance` member: no write path refuses a plan any
  more. The local-replica doc cipher's refusal of a plan now names both causes,
  an oversize payload and a write over a chunked envelope.
- `was.request()` uppercases `method` and `action` before signing, as `grant()`
  already does, so `was.request({ method: 'put' })` and an explicit lowercase
  `action` invoke the same `PUT` action the server verifies against. A lowercase
  method was signed verbatim and refused with 403.
- `Resource.meta()` documents that on an encrypted collection `contentType` and
  `size` describe the stored envelope, not the plaintext sealed inside it; the
  plaintext type comes from `get()` and the `add()` result.

### Fixed

- `Collection.configure()` with both `current` and `ifMatch` now uses the
  supplied `current` as the merge baseline only when its `etag` is the one
  `ifMatch` names; otherwise it re-reads. A stale `current` could previously
  merge over the changes between the two versions, and the pinned write would
  then be accepted.
- `Resource.setName()` / `setTags()` on a `/meta` read that resolves to null
  (404) refuse with `NotFoundError` before any write goes out; a unit test now
  pins that path, so the full-replacement write can no longer go out bare.
- `Collection.setMeta()` no longer clears the persisted `indexSchema` when the
  new `custom` does not name it. The stored schema is carried forward like the
  configuration members, so a `setMeta({ custom: { name } })` after a
  `declareIndex()` leaves the collection searchable. A `custom` that names
  `indexSchema` is still sent as given (`indexSchema: undefined` drops the
  stored schema), and the writing handle's codec now follows what it sent.
- An annotation write composes against the `meta()` read that preceded it
  without opening the stored `custom` a second time, and that holds for the
  first `meta()` on a handle too, which the codec resolution's own read answers.
  `declareIndex()` likewise writes against that read: one `GET` and one `PUT`
  instead of two `GET`s.
- A signed request whose URL lies outside the attached capability's invocation
  target (a Collection Metadata read under a resource-scoped grant, say) is now
  answered by the client the way the server would answer it, with nothing sent:
  `null` for a read, `NotFoundError` for a write. Before, the signer's local
  refusal surfaced as a generic `WasError`. The check is `isValidTarget` from
  `@interop/zcap`, the rule the server's verifier applies, so the two cannot
  disagree. Codec discovery under such a handle therefore fails closed with the
  advisory `EncryptionError`.

### Changed

- `@interop/zcap` 11.4.0, for the exported `isValidTarget`.
- `@interop/storage-core` ^0.39.0: `Action` names `HEAD`, so `grant()` accepts a
  GET and HEAD share grant without a cast.
- `UnknownEpochError` now extends `WasError` (so `mapError` passes it through
  unchanged), exposes `collectionId` and `kids` as own properties, accepts a
  `cause`, and is exported from the root entry beside `./edv` and `./sync`.
- decisions/0001 no longer claims a structured clone keeps an error's `name`; it
  now names the fields a worker boundary has to carry by hand.

## 0.98.0 - 2026-10-12

### Added

- `isCollectionTombstoneSummary` and the `CollectionTombstoneSummary` type are
  re-exported from the root entry, beside `CollectionSummary` and
  `CollectionsList`, so a consumer can tell a tombstone in a `?include=deleted`
  listing apart without a direct `@interop/storage-core` dependency.

## 0.97.1 - 2026-10-12

### Fixed

- A chunked decrypt buffered to a `Blob` now surfaces the stream's own
  `NotFoundError` or `EncryptionError` in browsers. Chromium replaced it with a
  bare `TypeError: Failed to fetch`.
- A chunk whose ciphertext fails its AEAD check, or whose content key the
  reader's key does not unwrap, now errors a chunked read with `EncryptionError`
  (the cipher's named error as `cause`), on both the buffered and the streamed
  path. The mapping matches the cipher's `IntegrityError` and `KeyMissError` by
  name, so any other error (a malformed chunk, a bug, one of this library's own
  typed errors such as a lazy epoch key's `KeyUnwrapError`) passes through
  unchanged instead of being relabeled as tampering. The document decrypt path
  classifies an integrity failure by the same name. Requires
  `@interop/minimal-cipher` 7.11.0.
- A binary decrypt builds its `Blob` through a `data:` URL fetch where the
  `Blob` constructor refuses bytes (React Native). The URL names a fixed media
  type and the content type is set on the resulting `Blob`, so a type with
  parameters survives. The fallback buffers the payload several times over, so a
  large resource is better read through `decodeStream` there.
- Buffering a decrypt stream into a `Blob` cancels the stream before rejecting
  on a chunk that is not bytes, so the chunk reads it holds open are released.

## 0.97.0 - 2026-10-11

### Changed

- `WasClient`'s `serverUrl` is now the server's Spaces Repository URL
  (`https://host/spaces/`), not the server root. The client derives the root for
  Space paths and zcap `invocationTarget`s as its parent (`was.baseUrl`). It
  refuses, with `ValidationError`, a `serverUrl` that is not an absolute
  `http(s)` URL ending in a `spaces` segment, or one with a doubled slash, a
  query, or a fragment. Service discovery `HEAD`s `serverUrl`, a URL the WAS
  server itself answers; the root is often a landing page with no `service`
  link. A server that advertises its Spaces Repository at another base URL is
  refused with `IncompatibleServerError`; the comparison is in canonical form,
  so host case, a default port, or a trailing slash is not a difference.
  `createSpace` and `listSpaces` address the canonical `serverUrl`.
- `./paths`: `toUrl` and `parseSpaceTarget` take `baseUrl` (formerly
  `serverUrl`), and `parseAbsoluteSpaceTarget` returns `baseUrl`.
- `./paths`: `parseAbsoluteSpaceTarget` returns `null` for a target whose base
  has a doubled slash (`https://host//was/space/x`), is not `http(s)`, or
  carries a query or fragment, the same rule `baseUrlOfSpacesUrl` applies, so a
  `baseUrl` it returns always forms a `serverUrl` the `WasClient` constructor
  accepts.
- `./paths`: `parseSpaceTarget` compares the target with `baseUrl` in parsed
  form, so a capability target that differs from the canonical `baseUrl` only in
  host case or a default port still classifies. It returns `null` for a target
  with a query or fragment.
- `IncompatibleServerError` for an advertised Spaces Repository URL that is not
  one (no `spaces` segment, a query) now names the malformed URL instead of
  reporting a location mismatch.

### Added

- `./paths`: `spacesUrl({ baseUrl })` and `baseUrlOfSpacesUrl(url)` convert
  between a server base URL and its Spaces Repository URL.

## 0.96.0 - 2026-10-11

### Added

- `ProfileKeyAgreementKey` (`./identity`): the type of `ProfileAgents`'
  `keyAgreementKey`, an `IKeyAgreementKey` that also carries its
  `publicKeyMultibase`, so a consumer publishing the key's verification method
  reads the multibase with no cast.

## 0.95.0 - 2026-10-11

### Changed

- Depend on `@interop/vh-resource-log` 0.8.0: the log-governed descriptor
  store's `seal()` passes its last verified view as `sealResourceLog`'s
  `current` hint (formerly `verified`).

## 0.94.0 - 2026-10-10

### Added

- `parseAbsoluteSpaceTarget(target)` on the `./paths` entry: classifies an
  absolute WAS URL on a server not known in advance, reading the server base URL
  (sub-path mounts included) off the target itself.
- `allowsAction({ zcap, action })` on the root entry: a case-insensitive
  `allowedAction` check that reads an absent or empty list as unrestricted.
  `Collection.changes()` picks its `POST` / `GET` form through it.
- `isDenialError(err)` on the root entry: a 401/403 or the masked 404 WAS
  answers an unauthorized caller with, named or bare.

## 0.93.2 - 2026-10-09

### Changed

- Depend on `@interop/vh-resource-log` 0.7.0, whose `ResourceLogController`
  exposes `documentAt` in place of `assertionKeysAt`.

## 0.93.1 - 2026-10-06

### Changed

- Update to latest zcap and jsonld-signatures deps.
- The `isEncryptedEnvelope` JSDoc no longer presents plaintext tolerance as a
  read-path default. It now states that the predicate is a shape test, that an
  encrypted collection refuses a non-envelope body on read (as `EdvCodec.decode`
  already does), and that legacy-row tolerance belongs on an explicit migration
  path only.

## 0.93.0 - 2026-10-05

### Changed

- BREAKING: the sync port's `putMeta` no longer accepts a `writerId` option and
  never writes a `writerId` member into a `/meta` body. Writer attribution
  belongs to the content record alone (the `Writer-Id` header on `putContent`
  and `deleteContent`, still declare-or-clear); the spec now has a server ignore
  the member on an Update Resource Metadata request.

### Added

- The integration tier (`pnpm test:integration`) boots the reference server
  in-process when `TEST_SERVER_URL` is unset, through a `was-teaching-server`
  devDependency, and runs in CI. A set `TEST_SERVER_URL` still selects an
  external server.
- A live-server test for `ensureSpace` and `ensureSpaceAndCollection`, threading
  the served Space description through both passes.
- `ResourceData` admits a `ReadableStream<Uint8Array>`. On an encrypted
  collection, `add(stream)` and `put(id, stream)` always write it as a document
  plus chunk resources, without buffering, whatever its size. `put(id, stream)`
  keeps the create-only rule. Over an existing document it throws
  `ValidationError` before the stream is read. The content type is the explicit
  `contentType`, then the guess from the id's extension, then
  `application/octet-stream`.
- A stream is refused with `ValidationError` by a plaintext collection and by a
  content-addressed collection (`idDerivation: 'content'`). On a plaintext
  collection, buffer it into a `Blob`.
- A chunked write that fails midway cancels the caller's stream, so the source
  behind it (a file handle, a response body) is released.
- `getStream()` on `Resource` and `getStream(id)` on `Collection` read a
  resource as a byte stream. They resolve `{ stream, contentType?, etag? }`, or
  `null` for a missing resource. `contentType` is the bare media type (no
  `; charset=...`) on every collection. On an encrypted collection a chunked
  document's decrypt stream is returned unbuffered, and its chunks are fetched
  as the stream is read. A missing chunk errors the stream with `NotFoundError`
  and a tampered one with `EncryptionError`, rather than failing the call.
  `get()` still returns a `Blob`.
- An optional `decodeStream(response, expectedId?, context?)` method on
  `ResourceCodec`, resolving `{ stream, contentType? }`. The identity codec and
  `EdvCodec` implement it. A codec without it is read through `decode`, and the
  value is converted to a stream in memory.
- Replica registration on `Space`, over `/space/:id/replicas`:
  `registerReplica(registration)`, `replicas()`, `replica(id)`,
  `deregisterReplica(id)` and `replicaStatus(id)`. All five are controller-only
  on the server. `registerReplica()` throws `ValidationError` for a malformed
  body and `ConflictError` for `replica-refused` or `id-conflict`, told apart by
  the error's `type`. The three reads return `null` on the masked 404 and throw
  `WasServerError` on a 2xx with no JSON body. `deregisterReplica()` resolves
  `{ outcome: 'deleted' | 'not-found' }`, since the masked 404 also covers a
  delegated caller's refusal.
- The types `ReplicaRegistration`, `ReplicaSummary`, `ReplicaRole`,
  `ReplicaListing`, `ReplicaStatus`, `ReplicaCollectionStatus`,
  `ReplicaStallReason` and `WriteStamp`, and the `ProblemTypes` registry,
  re-exported from the package root.
- `space.describe()` surfaces the server-derived, read-only `replicas` member of
  the Space Metadata object.
- `collection.meta()` and `collection.describe()` surface the server-managed
  `created` write stamp. No write sends it, nor the `updatedAtCounter` and
  `originId` members of the object's own stamp.
- `collection.changes()` sends the read-only `GET .../query?profile=changes`
  form when the bound capability's `allowedAction` excludes `POST` (a GET-only
  pull capability), and `POST` otherwise. A `method` option overrides the
  derived form, and `resourceChanges()` accepts and forwards it.

### Changed

- `mapError` dispatches on the full problem-type URI through a `Map` instead of
  a plain object keyed by the `#fragment`. A `type` such as `x#constructor` no
  longer returns a non-`Error`, and `x#toString` no longer throws out of
  `mapError`. Every `ProblemTypes` kind now resolves to a typed subclass:
  `encryption-scheme-mismatch` (422), `unsupported-encryption-scheme` and
  `invalid-cursor` map to `ValidationError`; `replica-refused`,
  `revisions-immutable` and `resource-immutable` map to `ConflictError`. A bare
  422 status also maps to `ValidationError`.
- Server-supplied `title`, `type`, `errors[].detail` and `errors[].pointer` are
  stripped of control characters and length-capped before they are stored on the
  error; a non-string `type` or `title` is dropped instead of being stringified
  into the message. The joined key ids in an `UnknownEpochError` message get the
  same treatment.
- `WasSyncConflictError`, `WasSyncNotFoundError`, `WasSyncAuthError` and
  `WasSyncCheckpointError` keep their default `status` when the caller passes
  `status: undefined`.
- `agentsFromSecret` trims the secret before derivation and throws
  `ValidationError` on an empty or whitespace-only secret. Previously such
  secrets derived fixed, publicly computable identities. A secret with
  surrounding whitespace now derives a different identity than before.
- **BREAKING**: `replicas` and `zcaps` are reserved Collection ids. Handle
  constructors and path builders reject them with `ValidationError`, so a
  Collection already created under either id is no longer addressable through
  the handle API (only through `was.request()`).

## 0.92.0 - 2026-10-05

### Changed

- **BREAKING**: `BOOTSTRAP_KEY_NAME` is now `'bootstrap-key'` (was the
  misspelled `'boostrap-key'`). The name is an HMAC input in
  `CapabilityAgent.fromSeed`, so every did:key derived from a client seed or
  controller secret changes, and with it every existing account's data identity.
  No migration is provided.

## 0.91.0 - 2026-10-04

### Added

- A `requireGoverned` option on `acquireDescriptor`, `acquireDescriptors`, and
  `createRefreshingEdvDocCipher`. When set, a descriptor is adopted only through
  a source that declares `verifiesHistory`. A plain source is refused up front
  with `UnverifiedDescriptorError`. This closes the downgrade where a host
  strips `history` and serves an epoch it minted.

### Changed

- `UnverifiedDescriptorError` also covers the `requireGoverned` refusal.

## 0.90.2 - 2026-10-04

### Added

- `./sync` re-exports `isWriteStamp` and `isMetaStamp` from
  `@interop/storage-core`, so a replication consumer that patches a stamp as a
  unit checks it from the entry that hands it over.

## 0.90.1 - 2026-10-04

### Added

- Release the `WriteAck` from below.

## 0.90.0 - 2026-10-04

### Added

- `WriteAck` carries the write's own stamp (`updatedAt`, `updatedAtCounter`,
  `originId`), the `/meta` record's stamp under `meta` on a metadata write, and
  `createdBy` on a create. `putContent`, `deleteContent`, and `putMeta` lift
  them from a `2xx` body in the Resource Metadata shape; a `204` acks the `etag`
  alone, as before. `putMeta` returns an ack that carries a body but no `ETag`
  instead of `undefined`.
- `getPolicyWithEtag()` on Space, Collection, and Resource reads the
  access-control policy with its `ETag` validator. The policy body carries the
  server-derived write stamp (`updatedAt`, `updatedAtCounter`, `originId`),
  which `@interop/storage-core` 0.34.0 types on `PolicyDocument`.
- `PolicyTombstone` and `PolicyChangeDocument` are re-exported from
  `@interop/storage-core`. A `kind: 'policy'` entry in the `changes` feed passes
  through `Collection.changes()`; `documents()`, `resourceChanges()`, and the
  sync port skip it, as they do every non-Resource kind.
- `createSpace()` takes an optional `type` array, so a client can create a typed
  Space (e.g. `['AuxiliarySpace', 'Space']`). Tests cover that each
  `listSpaces()` item carries its `type` array, auxiliary Spaces included.

### Changed

- **BREAKING**: `setPolicy()`, `setPublic()`, and `clearPolicy()` return
  `{ etag? }` (the policy's new `ETag`, or the tombstone's on a delete) instead
  of `void`. `setPolicy()` and `setPublic()` take `{ ifMatch, ifNoneMatch }` and
  `clearPolicy()` takes `{ ifMatch }` as conditional-write preconditions, sent
  as `If-Match` / `If-None-Match: *`; a failed precondition throws
  `PreconditionFailedError`.
- `@interop/storage-core` bumped to `^0.35.0`.

### Fixed

- `setName()` / `setTags()` on a Resource whose `/meta` has never been written
  no longer throw `NotSupportedError`. A fresh Resource reads with no `meta`
  stamp and no `ETag` (the server mints the validator with the first metadata
  write), so the first patch is a guarded create under `If-None-Match: *`. A
  read that carries the `meta` stamp but no `ETag` is still refused, and so is a
  Collection read with no `ETag`: the Collection Metadata object has no
  unwritten state, so its `setName()` / `setTags()` never take the create path.
- Docs and the integration test for a revocation submitted to the wrong Space
  now match the server: a foreign-rooted capability is denied with the masked
  `NotFoundError`, not `ValidationError`.

## 0.89.1 - 2026-10-04

### Added

- `./sync` re-exports the `ResourceMetaStamp` and `WriteStamp` types from
  `@interop/storage-core`, the stamp shapes `WireDoc` and `MasterState` carry,
  so a replication consumer names them from the entry that hands them over.

## 0.89.0 - 2026-10-04

### Changed

- **BREAKING**: `Collection.changes()` returns the widened feed: a
  `ChangeDocument` union discriminated on `kind`. Beside `resource` entries it
  passes through the Collection's `collection-metadata` and `log` entries (`id`
  is the record's URL) and any kind the client does not know. A tombstone is
  marked `deleted` (renamed from `_deleted`).
- `changes()` refuses an entry with no `data` only when it is a live JSON
  Resource. A binary or `text/jsonl` Resource, which carries no `data`, is
  accepted.
- **BREAKING**: `Collection.documents()` returns `ResourceChangeDocument[]`. It
  keeps live JSON Resources only and drops a Resource rewritten to a non-JSON
  type.
- The sync port's `query` hands on JSON Resources and their tombstones only,
  mapping `deleted` to `WireDoc._deleted`. A page whose entries are all skipped
  is not returned empty: the port resumes from its checkpoint until it has a
  document or the feed ends. `WireDoc` now derives from
  `ResourceChangeDocument`, so it carries `kind` and `contentType`.
- Adds `Collection.resourceChanges()`, the async generator that walks the feed
  page by page, keeps the `kind: 'resource'` entries, and guards against a
  server that repeats a checkpoint. `documents()` and the sync port's pull build
  on it.
- Re-exports the `ResourceChangeDocument` and `ContainerChangeDocument` types
  and the `isResourceChange` and `isJsonResourceChange` feed guards.
- Requires `@interop/storage-core` 0.33.0.

## 0.88.0 - 2026-10-03

### Changed

- `pnpm test` now runs the integration tier (`test:integration`) between the
  unit and browser tiers. It still skips when `TEST_SERVER_URL` is unset.
- Test audit: the guarded-write tests now assert the `If-Match` header on the
  wire; the governed-descriptor type rule is reached by a signed wrong-type
  append; the chunked `add()` integration test checks for chunk resources on the
  server; service discovery from a 404 goes through `discoverService`. Removed
  tests that could not fail or duplicated a sibling.

## 0.87.0 - 2026-10-03

### Changed

- **BREAKING**: `parseEtag` is removed from `./sync`, with `WriteAck.version`,
  `MasterState.version` and `MasterState.metaVersion`. The server's `ETag` is
  now `"<generation>.<ms>.<counter>.<originId>"`, which has no revision number
  to read. The client reads nothing out of it; the write stamp comes from the
  change feed or `/meta`. A write acks its `etag` alone. Echo it verbatim as
  `ifMatch`.
- **BREAKING**: `WireDoc` follows the storage-core `ChangeDocument`. It carries
  required `updatedAtCounter` and `originId` beside `updatedAt`, and the `/meta`
  record's stamp nested as `meta`. Its `version` and `metaVersion` members are
  removed.
- `MasterState` carries optional `updatedAtCounter`, `originId` and `meta`, read
  from the Resource's `/meta` object. Each stamp is copied whole or not at all
  (storage-core's `isWriteStamp` / `isMetaStamp`); a `/meta` object without a
  whole stamp leaves the epoch-zero `updatedAt` placeholder in place.
- Requires `@interop/storage-core` 0.29.0.

## 0.86.0 - 2026-10-02

### Changed

- **BREAKING**: `WriteAck.version` and `MasterState.version` are optional. The
  sync port sets them only when the `ETag` has the reference server's
  `"<generation>.<version>"` form. An opaque validator such as `"a1b2c3"` or
  `"3"` acks its `etag` with no `version`, and a hidden or missing `ETag` acks
  neither. The port no longer substitutes `version: 0`. Echo `etag` as
  `ifMatch`; `parseEtag` is a convenience for that one form. (WCL-75)

## 0.85.0 - 2026-10-01

### Added

- `WasSyncCheckpointError` (a `ValidationError` subtype) and its `err.name`
  predicate `isSyncCheckpointError` on `./sync`: the sync port's `query` raises
  it when the server refuses the presented `changes` checkpoint
  (`invalid-request-body` at `#/checkpoint`), so a pull loop restarts from the
  beginning instead of retrying. A 400 of that kind pointing elsewhere stays a
  plain `ValidationError`.
- Port signals carry the mapped error's `problems`.

## 0.84.0 - 2026-10-01

### Added

- `WasError.problems`: the `problem+json` body's `errors` entries as sent, each
  `{ detail, pointer? }`, so a caller can tell which request member a 400
  refused (e.g. `#/checkpoint`). `details` stays as the `detail` strings.

## 0.83.0 - 2026-10-01

### Changed

- **BREAKING**: the `changes` feed checkpoint (`ChangesCheckpoint`,
  `SyncCheckpoint`) is an opaque string, replacing the `{ id, updatedAt }`
  object. Store it, compare it by equality only, and echo it verbatim. Each
  `ChangeDocument` carries its own `checkpoint`, which resumes right after that
  document. A server refuses a checkpoint it did not issue, including a stored
  object one, with `invalid-request-body` (400); restart the pull from the
  beginning.
- `Collection.documents()` detects a non-advancing feed by comparing the
  checkpoint string itself.

## 0.82.0 - 2026-10-01

### Added

- `EdvDocCipher.encrypt` takes an optional `id`: it seals a new document at that
  resource id rather than one the cipher mints or derives, through the same
  codec path a Collection handle's `put` of a new document uses. The envelope
  binds the id, so a `decrypt` under another id is refused. A human-readable id
  throws `ValidationError`. The shared `DocCipher` interface is unchanged.

## 0.81.0 - 2026-10-01

### Changed

- Doc-only: `Space.revoke` and `removeRecipient`'s default pull-axis comment now
  say a capability chain that no longer verifies answers `NotFoundError` (the
  server's masked denial), not `ValidationError`, and that the default pull axis
  does not swallow it.

## 0.80.0 - 2026-09-28

### Added

- `EdvDocCipher.decrypt` takes an optional `chunkSource`
  (`({ docId, chunkIndex }) => Promise<IEDVChunk | undefined>`, exported as the
  `ChunkSource` type) in place of `context`. It reassembles a chunked envelope
  from chunks the caller already holds, with no `spaceId` and no request. The
  sealed chunk count and bound-id checks apply as on the network path. A chunk
  the source does not hold throws `NotFoundError`. Passing both `context` and
  `chunkSource` throws `ValidationError`. The shared `DocCipher` interface and
  `ResourceCodec.decode` are unchanged.
- `EdvDocCipher.isPendingStub({ id, envelope })` (and `EdvCodec#isPendingStub`)
  tells whether a stored envelope is the pending stub a torn chunked write
  leaves. It reads only sealed state, after the usual binding check. Deleting
  the resource removes the stub and its chunks.
- `blobBytes` is exported from `./edv/cipher`, `./edv/core` and `./edv`.
- `Resource.put()` on an encrypted collection stores a binary payload over
  `maxBlobBytes` as a chunked document when no document is stored at that id
  yet, as `add()` does. The first write is create-if-absent, so a taken id
  surfaces as `PreconditionFailedError` (412). `put()` over an existing document
  still refuses the payload with `ValidationError`.

### Changed

- A chunked read refuses with `EncryptionError` a chunk whose protected-header
  `was` binding differs from the envelope's (a chunk of another resource or
  another epoch), on the network path and the `chunkSource` path alike.
- A chunked write that hits a 507 rethrows `QuotaExceededError` (with the
  original as `cause`) after its cleanup, in place of an `EncryptionError`. The
  message after any other partway failure no longer claims the chunks were not
  written.
- A chunked write whose first document write gets a 412 rethrows the
  `PreconditionFailedError` in place of the EDV core's `DuplicateError`.
- A chunked write's final document update is sent with `If-Match` on the stub's
  `ETag`. If another writer replaced the stub in between, the write throws
  `PreconditionFailedError` and leaves that document in place. The cleanup
  delete after any other failure is conditional on the same `ETag`.
- `WasTransport.update` sends `If-Match` when the transport's last document
  write was to the same id and returned an `ETag`. `deleteDocument` takes an
  optional `ifMatch`.
- A chunked write that hits a 409 (a unique indexed attribute collision)
  rethrows `ConflictError`, as a single-request write does.
- `createRefreshingEdvDocCipher` returns an `EdvDocCipher`: it adds
  `isPendingStub`, `applyMeta`, and the `chunkSource` option on `decrypt`. The
  last `applyMeta` input is re-applied after a descriptor refresh.
- A codec built without a transport factory (a doc cipher with no `spaceId`) now
  reads chunked envelopes from a `chunkSource`. It still refuses the chunked
  write.

## 0.79.0 - 2026-09-28

### Added

- Client support for writer attribution (`writerId`): an optional `writerId` on
  `WasSyncPort.putContent`, `deleteContent`, and `putMeta`, sent as the
  `Writer-Id` header (or, for `putMeta`, a top-level body member) on the same
  declare-or-clear terms as `epoch`. `WireDoc` and `MasterState` surface the
  stored label. An empty `writerId` is refused locally with `ValidationError`.
  Depends on `@interop/storage-core`'s unpublished `writerId` support on
  `ResourceMetadata`, `ResourceSummary`, and `ChangeDocument` (currently
  consumed via a `link:` dependency pending publish).

## 0.78.0 - 2026-09-28

### Added

- `edvIdFromBytes` (`./edv/cipher`) formats 16 caller-supplied bytes as a
  deterministic EDV document id, for a caller minting one from a digest it
  already holds instead of `EdvDocumentCipher.deriveId`'s own hashing.

## 0.77.0 - 2026-09-28

### Added

- `isGovernedDescriptor` is exported from the root entry. It tells a
  log-governed collection's served `encryption` member (it carries `history`)
  from a client-written descriptor.

### Changed

- `ensureSpaceAndCollection` resolves `{ created: boolean }` in place of `void`.
  `created` comes from the guarded create itself. It is `true` only when this
  call's create made the collection, and `false` when the collection already
  stood or this call lost a create race and adopted the rival's. Callers that
  ignore the result are unaffected.

## 0.76.0 - 2026-09-28

### Changed

- The read path takes `isJsonContentType` from `@interop/storage-core` (0.21.0),
  the rule the WAS server shares, in place of a local copy.

## 0.75.1 - 2026-09-28

### Changed

- Update to latest vh-resource-log dep.

## 0.75.0 - 2026-09-27

### Changed

- **BREAKING**: `acquireDescriptor` (and so `createRefreshingEdvDocCipher`)
  refuses a fetched descriptor that carries `history` unless its source declares
  `verifiesHistory: true`. It throws the new `UnverifiedDescriptorError`, a
  subclass of `EncryptionError`, and does not cache the descriptor.
  `wasDescriptorSource` does not verify a governing log, so a log-governed
  collection must be read through a log-governed source. A wrapper around a
  verifying source must forward the flag.

## 0.74.0 - 2026-09-27

### Changed

- **BREAKING**: `removeRecipient` and `replaceRecipient` require
  `resolveRecipientKey`. A rotation wraps the fresh epoch secret only to the
  keys the resolver vouches for. The old default trusted every `did:key` kid in
  the server-read roster, so an injected roster entry received the fresh epoch.
  That resolver is now exported as `trustRosterDidKeys`, an explicit opt-in for
  an otherwise authenticated roster.

- A binary `Blob` write hashes its body incrementally for the `Digest` header,
  so memory use no longer grows with the upload size (via
  `@interop/http-digest-header` 3.2.0, now in the lockfile).

## 0.73.0 - 2026-09-27

### Changed

- **BREAKING**: a Collection's `generator` is now the `CollectionGenerator`
  object `{ id, origin?, url?, name? }` from `@interop/storage-core`, replacing
  the DID string. `generatorOrigin` is removed from `CollectionWritableFields`,
  `Space.createCollection`, and `ensureSpaceAndCollection`; the origin is now
  `generator.origin`. A write carrying `generator` replaces the stored object
  whole. `CollectionGenerator` is re-exported from the root entry.

## 0.72.0 - 2026-09-27

### Added

- Export `currentEpochOf` from `@interop/was-client/edv` (and from `./edv/core`
  and `./edv/cipher`). It returns the roster entry a descriptor's `currentEpoch`
  names, and throws `EncryptionError` when that entry is absent or unlisted.

## 0.71.0 - 2026-09-18

### Added

- `@interop/was-client/edv/cipher`, a third encrypted-collection entry point
  carrying the log-free part of the offline half: `EdvCodec`, the doc ciphers,
  the key-epoch and recipient primitives, the epoch roster helpers, the blinding
  keys, `resourceDescriptorStore`, and the constants. It leaves out the
  log-governed descriptor stores, so a consumer that only decrypts bytes it
  already holds evaluates no `@interop/vh-resource-log` or
  `@interop/did-method-webvh` module, on top of no transport module.
  `@interop/was-client/edv/core` re-exports all of it and adds the log-governed
  descriptor stores; `@interop/was-client/edv` is unchanged.

## 0.70.0 - 2026-09-18

### Added

- `@interop/was-client/edv/core`, a second encrypted-collection entry point
  carrying the transport-free half of the surface: `EdvCodec`, the doc ciphers,
  the key-epoch and recipient primitives, the epoch roster helpers, the blinding
  keys, `resourceDescriptorStore`, the log-governed descriptor store, and the
  constants. A consumer that decrypts bytes it already holds imports this entry
  and never evaluates `WasTransport` or anything behind it, since ESM evaluates
  every module a barrel names. `@interop/was-client/edv` re-exports all of it
  and adds the modules that talk to a server (`createEdvEncryption`,
  `wasTransportFactory`, `WasTransport`, `collectionDescriptorStore`, descriptor
  acquisition, `DescriptorRefreshPolicy`, `createRefreshingEdvDocCipher`).
  Nothing was removed from `./edv`; online consumers keep importing it
  unchanged. Install size does not change either -- the package keeps every
  dependency it had.

- `didKeyResolver` is exported from both encrypted entries. It was already the
  resolver the codec hands the cipher, reachable only by deep import.

- `IRootZcap` and `IDID` are exported from the root entry, `IRootZcap` also from
  `@interop/was-client/paths` (the return type of its `rootCapability`), and
  `CustomWithIndexSchema` from the root entry. All three were already the types
  of a public value; none had a reachable annotation.

### Changed

- `space(id, { encryption })` is honored. `HandleOptions` always declared the
  member, but `WasClient.space()` dropped it, so an intended `'plaintext'`
  override still encrypted. It is now the default for `space.collection(id)`,
  which already forwarded it to `collection.resource(id)`. `createCollection` is
  unaffected: the handle it returns reflects the collection's own `encryption`
  declaration.

- `WasClient`'s internal client context reads `controllerDid` lazily. A
  `ZcapClient` holding a delegation signer and no invocation signer previously
  threw `ValidationError: The wrapped ZcapClient has no invocationSigner id`
  from `grant()` and `space()` -- naming a signer neither operation uses. The
  DID is now read only where it is needed (`createSpace`'s controller default
  and `rootCapability`'s client-side controller).

- `was.grant()` with neither `target` nor `capability` throws `ValidationError`
  instead of a raw ezcap `TypeError` a consumer catching `WasError` would miss.

- Corrected the `zcaps` comment in `src/internal/paths.ts`. It claimed the
  revocation route is deeper than any Collection route; both reach the same
  depth. What makes a Collection named `zcaps` unable to shadow it is that a
  zcap id is an absolute URI (so the final segment matches no reserved
  sub-resource segment) and that the routes are method-disjoint. Comment only.

- `readCollectionMetadata` moved from `src/internal/describe.ts` to
  `src/internal/meta.ts`, beside the rest of the `meta` I/O. `describe.ts` is
  now pure Collection Metadata object helpers with no transport import, so
  `src/edv/descriptorStore.ts` and `src/edv/logGovernedDescriptorStore.ts` no
  longer reach `internal/request.ts` at runtime. Internal only; no export or
  behavior change.

- `wasTransportFactory` and `createEdvEncryption` moved out of
  `src/edv/EdvCodec.ts` into `src/edv/transportFactory.ts` and
  `src/edv/encryption.ts`; `EdvCodec.ts` now imports `WasTransport` as a type
  only, and `createEdvDocCipher` loads the transport factory with a dynamic
  `import()` on the branch that has a `spaceId`. A caller building the offline
  doc cipher, `buildEdvCodec` or `encryptOnlyEdvCodec` no longer evaluates
  `WasTransport`. `@interop/was-client/edv` exports both functions under the
  same names; no export or behavior change.

- `src/edv/` imports `@interop/edv-client` through that package's new
  transport-free `./core` entry rather than its root, and the minimum version is
  now 17.9.0. The root entry also carries `EdvClient` and `HttpsTransport`,
  which load `@interop/http-client` and `@interop/http-signature-zcap-invoke` at
  module scope. This package brings its own `WasTransport` and uses neither
  class, so `@interop/was-client/edv` no longer evaluates the two HTTP packages
  through the EDV client. No export changes.

## 0.69.0 - 2026-09-17

### Added

- `requireResourceId` is exported from `@interop/was-client/sync`. It is the
  guard both built-in ciphers already run before verifying a stored body, so a
  consumer writing its own `DocCipher` refuses a missing resource id with the
  same `ValidationError` instead of hand-rolling the check.

## 0.68.0 - 2026-09-16

### Changed

- Breaking: `Space.configure` and `Collection.configure` answer with
  `{ description, etag }` rather than the description alone. `etag` is the
  validator the write itself returned, so a caller that configures a container
  and then writes it again under a compare-and-swap no longer re-reads for a
  baseline, or drops to `replaceDescription` and reimplements the create-race
  handling `configure` owns. Both `replaceDescription` methods already answered
  in this shape and are unchanged.
- `Space.configure` takes its answered description from the server's body on a
  create, instead of echoing the body it composed. The server is the authority
  on the members it settles, so a create no longer reports `type` as absent
  where the server had settled one. `Collection.configure` already did this.

## 0.67.2 - 2026-09-16

### Changed

- Update to latest storage-core@0.18.0.

## 0.67.1 - 2026-09-16

### Changed

- Documentation and test expectations follow the problem-type base identifier
  rename to `https://w3id.org/pws`. Error mapping keys off the fragment of a
  problem type, not its base, so behavior is unchanged.

## 0.67.0 - 2026-09-16

### Removed

- Breaking: the backend-feature vocabulary, in full. Conditional writes and key
  epochs are baseline WAS server requirements, `chunked-streams` is a
  conformance requirement of the profiles that define the chunk endpoints, and
  `changes-query` moved to the service description's `features`, so no
  backend-level token is left to probe. Gone: `src/internal/features.ts`
  (`FeatureProbe`, `BackendFeatures`, `collectionBackendFeatures`), the
  `FeatureProbe` export from the core entry, `Collection.features`,
  `CodecRequestContext.features`, and the `features` option on `WasTransport`.
  `blinded-index-query` and `governed-history-logs` will be tokens of the WAS-EC
  version entry once that profile registers one; until then the server's `501`
  is the only signal, as it already was for `Collection.find()`.
- Breaking: the degraded paths the vocabulary paid for. `WasTransport.insert` is
  always the atomic `PUT` with `If-None-Match: *` (the non-atomic
  `HEAD`-then-`PUT` fallback is gone); `compareAndSwap` has no
  `allowUnconditional` opt-out, so `Collection.setMeta` / `configure`,
  `Space.configure` and `setName` / `setTags` are a guarded compare-and-swap
  over anything already stored, and creating from an absent object is the
  guarded `PUT` with `If-None-Match: *`; `Resource.put` no longer refuses an
  insert-after-unreadable-pre-read, since the server enforces the
  `If-None-Match: *` guard.
- Breaking: the `no-feature` refusal. `NotSupportedError` no longer means "the
  backend advertises no `conditional-writes`". The `no-validator` refusal stays:
  a guarded write whose read returned no `ETag` is still refused, since CORS can
  hide the header from a browser client. `setName` / `setTags` on metadata that
  cannot be read now throw `NotFoundError` rather than patching onto an empty
  object.
- The `storageMode` member of a backend registration, dropped from the spec and
  from `@interop/storage-core`; the register example no longer sets it.

### Added

- `isNotSupportedError` on the `./sync` subpath, beside the other `err.name`
  predicates, and the `NotSupportedError` class re-exported there. A replication
  driver classifies the guarded-write refusal without importing the core entry,
  and treats it as permanent rather than retrying the batch.

## 0.66.0 - 2026-09-16

### Changed

- Breaking: `DocCipher.decrypt` takes `{ id, envelope, context? }` and resolves
  `Json | Blob`. `id` is required: the resource id the replica read the body
  under. A call without it throws `ValidationError` from both built-in ciphers.
  `context` is an optional `CodecRequestContext`.
- `createEdvDocCipher` and `createRefreshingEdvDocCipher` accept an optional
  `spaceId`. With it and a `context`, `decrypt` reassembles a chunked envelope
  from its chunk resources and resolves a `Blob`.
- `Collection.codecContext()` is public, so a sync replica can pass it to
  `DocCipher.decrypt`.
- Breaking: guarded writes against a backend whose descriptor was read and lists
  no `conditional-writes` throw `NotSupportedError` before any request. This
  covers `Resource.put` (whatever the collection's codec), `Resource.delete` and
  `Resource.setMeta` when they name `ifMatch` or `ifNoneMatch`, everything
  layered over them (`resourceLogStore({ resource })`,
  `resourceDescriptorStore`), and the sync port's `putContent`, `deleteContent`,
  and `putMeta` when they name a precondition. A descriptor that could not be
  read is not evidence either way, so the write proceeds: the probe reads a
  collection-level path, which a capability delegated for a single Resource can
  never read.
- `resourceLogStore({ collection })`, `Collection.setMeta`,
  `Collection.replaceDescription` and `configure` are not gated on
  `conditional-writes`. The governing history log and the Collection Metadata
  object version their own sub-resources, which a server implementing them
  honors regardless of the backend feature.
- `Resource.setName` and `setTags` drop their compare-and-swap pin, rather than
  refusing, on a backend advertising no `conditional-writes`; the update is then
  last-write-wins, as it already was against a backend serving no validator.
- Breaking: the recipient primitives, `declareIndex` / `declareIndexes`, and
  provisioning's late encryption declaration throw `NotSupportedError` when
  their read returned no `ETag`, instead of writing unconditionally. Collection
  and Space `configure`, `setMeta`, `setName`, and `setTags` still write
  unconditionally in that case.
- `logGovernedDescriptorStore`'s `replace` without a validator throws
  `NotSupportedError` instead of `ValidationError`.

### Added

- `isIntegrityError` predicate and an `IntegrityError` re-export on the `./sync`
  subpath.
- `Collection.features` exposes the handle's memoized backend-feature probe.
- Backend-feature probes are shared across every handle a client builds for the
  same collection and bound capability, so rebuilding handles (`fromCapability`
  per resource, `collection(id)` in a loop) reads the backend descriptor once
  rather than once per handle.

### Fixed

- The EDV `DocCipher.decrypt` forwards the resource id to the codec, so a
  replication read verifies the envelope's resource binding. An authentic
  envelope for one resource presented under another id throws `IntegrityError`.
  Before, both id checks were skipped on every sync read.
- `createPlaintextDocCipher`'s `decrypt` recomputes the content id and throws
  `IntegrityError` when it differs from the resource id. Before, it returned any
  body unchanged.

## 0.65.0 - 2026-09-15

### Changed

- `Space.configure()` returns
  `Omit<SpaceMetadata, 'type'> & { type?: string[] }`. The returned `type` is
  the one sent (supplied or re-sent from the current description) and is absent
  when neither exists, instead of a fabricated `['Space']`. Its JSDoc now says a
  supplied `type` is sent as given on an update, where the server rejects a
  change.
- `writeHeaders()` throws `ValidationError` when a precondition names both
  `ifMatch` and `ifNoneMatch`, a pair no server state can satisfy.
- `epochRostersEqual` compares the whole epoch configuration: `scheme` and
  `version` as well as `currentEpoch` and the ordered epoch ids. A descriptor
  whose `scheme` or `version` changed now reads as a change. An absent `version`
  compares as `EDV_SCHEME_VERSION`. Its JSDoc and ARCHITECTURE.md say the epoch
  pin does not cover the recipients inside an epoch or the `hmac` member.

### Fixed

- `Space.configure()` pins its `PUT` to the `ETag` of the description it merged
  over, and re-reads and re-merges on a `412`. Before, concurrent configures
  overwrote each other. `current` accepts an optional `etag` for the first
  attempt. A backend without a validator still gets an unconditional `PUT`.
- A Collection Metadata write that loses a race (a `412`) after the caller
  supplied `current` now re-reads before retrying. Before, the retry reused the
  handle's stale earlier read, pinned to the old `ETag` again, and wasted one of
  its attempts on a second `412`.
- `Collection.replaceDescription()`, `Collection.setMeta()`, and a
  conditional-codec `Resource.put()` throw `ValidationError` for `ifMatch` plus
  `ifNoneMatch: true`. Before, the Collection writes sent a create and dropped
  `ifMatch`, and the codec path answered with a `PreconditionFailedError`.
- `Space.replaceDescription()` writes the handle's own `id` after the caller's
  description, so a description carrying another Space's `id` cannot retarget
  the write.
- `Space.registerBackend()` and `Space.import()` throw `WasServerError` naming
  the response content type when a 2xx carries no JSON body, instead of
  returning `null` through a non-null assertion.
- `isPublic()` on Space, Collection, and Resource documents that `false` also
  covers a policy not visible to the caller.

## 0.64.0 - 2026-09-14

### Added

- `discoverService({ url })` is exported from the root entry: the same discovery
  `WasClient.service()` runs, callable without a signer. A caller that holds a
  server-owned URL other than the base (the Spaces Repository URL, say)
  discovers once and hands the `description` to each client it builds through
  the `serviceDescription` constructor option, so no client sends the `HEAD` to
  a base URL the server may not answer.

## 0.63.0 - 2026-09-14

### Added

- `Collection.declareIndexes({ indexes })` declares a batch of blinded-index
  attributes in one compare-and-swap: one metadata read and one conditional
  write for the whole set, with newly added entries sharing one `revision` bump
  and one `addedIn`. `declareIndex` is now a thin wrapper over it.

## 0.62.2 - 2026-09-14

### Added

- `CollectionWritableFields.plaintext` (typed as the served
  `CollectionMetadata['plaintext']`): `configure({ plaintext })`,
  `replaceDescription({ plaintext })`, and `createCollection({ plaintext })`
  send a plaintext collection's server-side `indexes` declaration instead of
  stripping it. A supplied object replaces the stored one whole; a write that
  omits it carries the stored declaration forward, as before.

## 0.62.1 - 2026-09-14

### Added

- `isReservedCollectionId` and `isReservedResourceId` are exported from the
  `./paths` subpath, so a caller forming a path out of a value it did not choose
  can ask before calling a builder that throws on a reserved segment.
- `httpStatus(err)` is exported from the package root, beside `mapError`.

### Changed

- `describe()` / `describeWithEtag()` normalize a Collection Metadata object's
  `custom` on read: a stored `null` or empty object both mean "cleared" on the
  wire, and the returned object now carries no `custom` member in either case.
  Every other member is returned as served, and write composition still reads
  the stored object verbatim.

### Fixed

- Security fix: listing walks no longer follow a server-supplied `next` link
  outside the listing. A `next` outside the first page's origin or base path,
  one with a username or password in it, or one that is not a string URL, fails
  the walk with `WasServerError` and is not requested. Before, the client sent a
  signed invocation (with a root zcap synthesized for that URL) to any origin
  the server named. Covers `listSpaces()`, `Space.collections()` /
  `collectionsPages()`, `Collection.list()` / `listPages()` / `listItems()`, and
  the `publicListCollection*()` walks.
- A listing walk stops with `WasServerError` naming the listing URL after 10,000
  pages, instead of following an endless cursor without limit.
- Security fix: `removeRecipient` and `replaceRecipient` refuse with
  `EncryptionError` when the descriptor's `currentEpoch` is absent or names an
  epoch the roster does not list. Before, the rotation fell back to the last
  listed epoch. It could re-wrap the fresh epoch key to a reader an earlier
  rotation removed, or skip the rotation and report success.
- Security fix: an `edv` descriptor with key epochs but no `currentEpoch` is
  refused with `EncryptionError` when opening a codec or doc cipher, including
  the encrypt-only builds, and `canRoute` reports it unroutable. Before, writes
  sealed under the last listed epoch, which could be an epoch a removed reader
  still holds.
- The compare-and-swap retry loop behind the recipient operations and
  `declareIndex` now retries a `412` raised while reading, as it already did for
  a stale write. On a log-governed Collection, a served descriptor that lags a
  concurrent log append no longer fails the operation on its first attempt.

## 0.62.0 - 2026-09-13

### Added

- Service discovery: `was.service()` finds the service description through the
  `rel="service"` link on the response to an unsigned `HEAD` of `serverUrl`,
  reads it unsigned, and selects the WAS version to speak. It returns a
  `ServiceInfo` (`description`, `version`, `entry`, `spacesUrl`, `features`,
  `hasFeature()`), memoized per client. `{ refresh: true }` discovers again.
- `IncompatibleServerError`, and the `ServiceInfo`, `ServiceDescription`,
  `ServiceDescriptionVersionEntry`, and `PwsVersionEntry` type exports.
- A `serviceDescription` option on the `WasClient` constructor and
  `fromSigner()`, to select a version from a copy the caller already holds.

### Changed

- BREAKING: every signed request waits on service discovery first. A server
  whose responses carry no `service` link (pre-0.5), a malformed service
  description, or one that lists no v0.5 entry under `https://w3id.org/pws`
  makes every signed method reject with `IncompatibleServerError` before
  signing. There is no v0.4 fallback. Unsigned public reads are not gated.
- BREAKING: `createSpace()` and `listSpaces()` address the Spaces Repository URL
  from the service description instead of `/spaces/` under `serverUrl`. They
  throw `NotSupportedError` when the description has no `spaces` URL.
- Requires `@interop/storage-core` 0.15.0 or newer.

## 0.61.0 - 2026-09-12

### Changed

- BREAKING: a container's description is read and replaced at its reserved
  `meta` segment, not at the container URL: `space.describe()` /
  `space.configure()` / `space.replaceDescription()` now hit `/space/{s}/meta`,
  and `collection.describe()` / `collection.configure()` /
  `collection.replaceDescription()` now hit `/space/{s}/{c}/meta`. There is no
  DELETE at `meta`; the object exists exactly as long as its container does.
- BREAKING: the Collection's description and its former `/meta` metadata object
  are now one object under one `metaVersion` ETag, which advances on a
  configuration write (`configure`, `replaceDescription`) and an annotation
  write (`setMeta`, `setName`, `setTags`) alike. `Collection.describe()` and
  `Collection.meta()` both read that one object; `meta()` decodes `custom`
  through the codec and `describe()` does not.
- BREAKING: `CollectionDescription` and `SpaceDescription` are gone. Use
  `CollectionMetadata` and `SpaceMetadata` instead. Requires
  `@interop/storage-core` 0.14.1 or newer.
- BREAKING: a container URL is now canonically written with a trailing slash
  (`/spaces/`, `/space/{s}/`, `/space/{s}/{c}/`). The bare (slash-less) form
  only 308-redirects; the client never emits or follows it. `GET /space/{s}/`
  lists Collections, `POST /space/{s}/` creates one, `DELETE /space/{s}/`
  deletes the Space, and `DELETE /space/{s}/{c}/` deletes the Collection.
  `/space/{s}/collections/` is retired, and `spaceCollections()` is removed.
- BREAKING: the Space root capability target, and the `urn:zcap:root:` id this
  client mints for a Space, is now the canonical `/space/{s}/`. `Space.grant()`
  and `Collection.grant()` prefill their target with the trailing-slash
  container URL.
- BREAKING: because one validator now covers a Collection's configuration and
  its annotations, each of these writes is composed against a fresh read of the
  object -- a configuration write carries the stored `custom` envelope and its
  `epoch` stamp forward verbatim, an annotation write re-sends the configuration
  members -- and, with no caller-supplied precondition, is pinned to the version
  it composed against and rebases on a 412 through the shared bounded
  compare-and-swap loop. `ifNoneMatch: true` on a Collection Metadata write
  means "create the Collection only if it does not exist".
- A configuration write on an encrypted Collection that has no stored `custom`
  sends none. Under the v0.5 rule a non-empty `custom` must be a conforming
  envelope and an empty or omitted one clears, so the first key-epoch install
  and a rename of a never-annotated encrypted Collection go through. Requires a
  server carrying that rule.
- New path builder `spaceMeta(spaceId)`, exported from `./paths` beside
  `collectionMeta` / `resourceMeta`.
- BREAKING: `spaceItems()` and `collectionItems()` are removed from `./paths`. A
  container is one URL under one builder now that it lists its members, creates
  one, and is deleted at itself: use `spacePath()` and `collectionPath()`.
- `parseSpacePath()` accepts the bare (slash-less) container form as well as the
  canonical one, and says so: the targets it classifies are the
  `invocationTarget` strings of capabilities minted elsewhere, which this
  client's trailing-slash builders do not govern.
- Descriptor discovery and `Collection.meta()` now share one `GET`: the
  `encryption` descriptor and the persisted blinded-index schema live in the
  same object, so the resolution reads it once, builds the codec, and decodes
  that same read's `custom` for the schema. A `custom` the reader cannot open no
  longer fails the resolution: the schema stays empty and only `meta()` surfaces
  the refusal, so `get` / `put` / `add` / `list` keep working for a reader whose
  document keys are fine.
- BREAKING: an annotation write (`setMeta` without `ifNoneMatch`, `setName`,
  `setTags`, `declareIndex`) on a Collection Metadata object that cannot be read
  throws `NotFoundError` instead of upserting a configuration-less Collection
  over it. `ifNoneMatch: true` is the one annotation write that may create, and
  it no longer discovers a codec from stored state: it encodes `custom` with the
  plaintext codec (or the handle's `encryption` override), so the documented
  create-if-absent works on an encryption-capable client.
- `Collection.configure()` merges against the same version the write is pinned
  to, and re-merges on a 412 rebase, so a rival configuration change is merged
  over rather than re-cleared by a merge frozen before it landed.
- A configuration write that declares or changes the `encryption` descriptor
  re-seals the stored `custom` under the incoming descriptor's codec, and drops
  `custom` when this client cannot build that codec. Forwarding a plaintext
  envelope beside a new descriptor was rejected by the server (422,
  `encryption-scheme-mismatch`).
- A Collection Metadata write carries stored members this client does not model
  (`plaintext`, anything a newer server serves) forward instead of clearing
  them, and never echoes the server-managed ones (`id`, `type`, `url`,
  `linkset`, `createdAt`, `updatedAt`, `createdBy`).
- A read followed by a write of the same object is one `GET` plus one `PUT`
  again: `describe()`, `describeWithEtag()` and `meta()` leave the read they
  paid for as the baseline the next write composes against, and `configure`'s
  `current` option is that baseline rather than a merge source. A rebase
  re-reads.

## 0.60.0 - 2026-09-11

### Changed

- BREAKING: `ensureSpaceAndCollection`'s `generator` option is typed `IDID`,
  matching every other path that writes the field. Nothing verifies the value
  once it is stored, so the shape is checked where it is passed. A caller
  declaring `generator?: string` (freewallet's `wasRemoteStore`) no longer
  compiles and must narrow its own type.
- BREAKING: `resolveEpochKeys` now resolves the write epoch against the full
  epoch roster instead of the subset the reader is named in, and reports
  `namedInWriteEpoch`. A reader rotated off the current epoch writes through a
  public-only stand-in for it rather than falling back to an epoch it was
  rotated off of.
- BREAKING: `resolveHmacKey` takes a required `required` flag. `false` resolves
  `null` where a reader has no usable blinding entry, instead of throwing.
- `isEd25519DidKey` is a type predicate (`did is IDID`). What it checks is
  exactly what `IDID` asserts, so a caller passing a checked controller on to an
  `IDID` parameter -- `ensureSpaceAndCollection`'s `generator`, say -- narrows
  instead of casting. Not breaking: it still returns a boolean.
- `Collection.configure()`'s unreadable-description guard checks `backend` and
  `encryption` separately. Supplying one no longer exempts the other, since with
  nothing readable to merge from the omitted field is dropped either way.

### Fixed

- `Collection.putHistoryLog()` drops the memoized codec. On a governed
  collection the served `encryption` member is a projection of the log head, so
  a write there can rotate the epoch or flip the collection to encrypted;
  without the reset, the next write on the same handle sealed to the retired
  epoch, or wrote plaintext into an encrypted collection.
- A reader rotated off the current key epoch no longer seals new documents to
  that reader's own rotated-out epoch, whose key every removed recipient still
  holds. The read axis of a rotation no longer depends on the pull axis having
  taken effect.
- A reader rotated off a blinded-index collection can build a cipher again (an
  unindexed one) rather than failing to build any, so it keeps the history reads
  rotation leaves untouched.
- `addRecipient` skips the write when the reader is already a recipient of every
  epoch and of the blinding key, instead of appending a redundant signed entry
  (and pin write) per attempt.
- The unknown-epoch refresh guard is no longer spent by a refresh that failed;
  the read that did succeed is returned and the next unknown-epoch read retries.
- A first write whose backend feature probe fails transiently is refused with
  the fail-closed `ValidationError`, carrying the probe's error as its `cause`,
  instead of an unrelated network or auth error.
- `compareAndSwap` creates the seed on an absent store even when `mutate`
  reports nothing to change, instead of resolving a value it never wrote.
- `ensureSpaceAndCollection` keeps the create's typed failure when the
  confirming re-read fails too, instead of discarding it for the read's error.
- The sync port refuses a stored body it cannot carry as JSON instead of
  reporting a live resource as an empty document.
- `WasClient.listSpaces()`, `Collection.changes()`, `Collection.documents()`,
  and the created-resource `Location` parse report a malformed server response
  as `WasServerError` rather than as a raw `TypeError` / `URIError`.
- The late encryption declaration in `ensureSpaceAndCollection` hands the
  description it read to `replaceDescription` whole instead of listing the
  writable fields itself, so the site cannot drop a newly added field.

## 0.59.1 - 2026-09-10

### Changed

- Update to latest ed25519 key dep (`didKeySigner()`).

## 0.59.0 - 2026-09-10

### Added

- `generator` and `generatorOrigin` options on `ensureSpaceAndCollection`. The
  controller-asserted app attribution is stamped on the guarded create only; a
  collection that already stands keeps its attribution. `generatorOrigin` is
  dropped when `generator` is absent.

### Fixed

- The late encryption declaration in `ensureSpaceAndCollection` now carries a
  stored `generator` / `generatorOrigin` forward, so a replace-semantics server
  no longer drops the attribution.

## 0.58.0 - 2026-09-10

### Added

- `AlreadyRevokedError`, a `ValidationError` subclass `mapError` produces for
  the server's `capability-already-revoked` problem type, so a caller can make
  revoking twice a no-op by catching that name alone. Every other
  revocation-route 400 still surfaces as `ValidationError`.

## 0.57.2 - 2026-09-10

### Fixed

- Fix pnpm lock.

## 0.57.1 - 2026-09-10

### Fixed

- Drop storage-core workspace overrides.

## 0.57.0 - 2026-09-10

### Added

- `CapabilityRevokedError` and `CapabilityExpiredError`, `NotFoundError`
  subclasses `mapError` produces for the server's `capability-revoked` and
  `capability-expired` problem types. Both stay 404 on the wire and still match
  a `NotFoundError` catch; the `name` tells a holder that its grant was revoked
  or has expired rather than left ambiguous. Requires `@interop/storage-core`
  0.13.0.

### Changed

- `@interop/storage-core` dependency range raised to `^0.13.0`.

## 0.56.1 - 2026-09-09

### Changed

- Update to latest x25519 dep.

## 0.56.0 - 2026-09-09

### Changed

- `CapabilityAgent` now comes from `@interop/capability-agent`; the
  `@interop/webkms-client` dependency is dropped. The did:key derivation is
  unchanged.

## 0.55.0 - 2026-09-09

### Added

- `zcapClientForSigner({ signer })`, the one `ZcapClient` construction site,
  exported from the root `.` entry. It is hard-coded to `eddsa-jcs-2022` and is
  what `WasClient.fromSigner` now builds its client through.
- `./identity`, a new opt-in subpath carrying the did:key data-identity
  derivation moved here from `@interop/wallet-core/identity`, byte-for-byte:
  `agentsFromSecret`, `agentsFromSeed`, `agentsFromKeyAgent`, `ProfileAgents`,
  `BOOTSTRAP_HANDLE` (`'bootstrap'`) / `BOOTSTRAP_KEY_NAME` (`'boostrap-key'` --
  the typo is load-bearing and permanent), and `singleKeyResolver`. It pulls
  `@interop/webkms-client` (new dependency) and
  `@interop/x25519-key-agreement-key`, so it is not a core entry. Two checks
  tightened in the move: `agentsFromSeed` throws `ValidationError` on a seed
  that is not 32 bytes, and `singleKeyResolver` rejects an undefined id instead
  of matching it against an id-less key.

## 0.54.0 - 2026-09-08

### Added

- `./edv`: the descriptor acquisition and unknown-epoch refresh policy, moved
  here from `@interop/wallet-core/descriptors` so every consumer running an
  encrypted collection shares one rule for which epoch it encrypts under and
  when to ask again. `EncryptionDescriptorSource` / `EncryptionDescriptorCache`
  are the two seams a host implements, `wasDescriptorSource` is the source over
  a `WasClient` handle, `acquireDescriptor` / `acquireDescriptors` fetch and
  cache with the cached fallback whenever the fetch yields no descriptor
  (rethrowing a resource-log refusal past the cache, a continuity `rollback`
  excepted), `DescriptorRefreshPolicy` is the once-per-collection-per-session
  refresh guard, and `createRefreshingEdvDocCipher` is `createEdvDocCipher`
  bound to both, refusing fail-closed to build without a descriptor.
- `isKeyUnwrapError`, the `err.name` matcher for the cipher's not-a-recipient
  signal, beside `isUnknownEpochError` in `./sync` and exported from `./edv`
  too, beside the cipher that raises the class.

- `./sync`: `ensureSpaceAndCollection` and `ensureSpace` take an optional
  `capability`, the invocation capability every request rides (built into the
  `Space` handle the way `was.space(id, { capability })` does), so a client
  holding a delegated Space-subtree zcap rather than the root capability can
  provision a collection through them. A capability scoped below the bare Space
  URL cannot reach the Space half, so such a caller supplies `spaceDescription`.
  Absent, the root capability is invoked as before.

### Changed

- `./sync`: `WasSyncPort.putMeta` is required, as `createWasSyncPort` has always
  implemented it, and `WireDoc` types its `data` and `custom` bodies as `Json`
  (the shared `ChangeDocument` leaves them `unknown`), with `SyncPage` carrying
  those documents. A consumer that cast the port through `unknown` and probed
  for `putMeta` at runtime can drop both; a port implementation that omitted
  `putMeta` no longer type-checks. (WCL-39)
- `./sync`: on the default port (`mapAuthErrors` off) `putMeta` now raises
  `WasSyncNotFoundError` on a `404`, the signal `deleteContent` already raised,
  so a metadata-only edit against a resource another replica deleted is
  classifiable by `isSyncNotFoundError` and a push loop can corroborate it
  rather than retrying the batch forever. Under `mapAuthErrors: true` the masked
  `404` stays `WasSyncAuthError` with `status: 404`. The new signal is a subtype
  of `NotFoundError`, so an `instanceof NotFoundError` match still holds.

## 0.53.0 - 2026-09-08

### Added

- `Resource.getWithEtag({ as: 'text' })`: the read that returns a resource's
  text body together with its ETag validator. Unlike `getText()` it runs the
  codec (so it decrypts on an encrypted collection); a text-family or binary
  body reads as UTF-8 text and a JSON body is re-serialized, the `getText()`
  contract.
- `./sync`: `ensureSpaceAndCollection`'s `encryption` option accepts
  `'governed'` beside `'edv'` and `'plaintext'`. An absent collection is created
  with no `encryption` member (the descriptor-less `'plaintext'` create), and an
  existing one is never written to -- the late in-place `edv` declaration does
  not fire. The caller declares the governance afterwards, through the history
  log's guarded create.
- `Space.describeWithEtag()` and
  `Space.replaceDescription(fields, { ifMatch?, ifNoneMatch? })`, the pair
  `Collection` already had: the read returns the Space Description with its
  `ETag`, and the write sends the given fields with no client-side read or
  merge, under an optional compare-and-swap (`ifMatch`) or guarded create
  (`ifNoneMatch`), a failed precondition surfacing as `PreconditionFailedError`.
  `controller` is required (no default to the signer's DID). The result carries
  the new `etag`, plus the server's echoed `description` on a create only. Needs
  a server that versions the Space Description (was-teaching-server 0.29.0).
- `Collection.replaceDescription` accepts `ifNoneMatch: true`, the guarded
  create-if-absent, beside `ifMatch`.

### Changed

- `./sync`: `ensureSpace` and `ensureSpaceAndCollection` create an absent Space
  or collection with the guarded create (`If-None-Match: *`) through
  `replaceDescription` instead of a merging `configure`. Two clients booting at
  once can no longer both create; the loser re-reads the winner's description
  and continues from it (the late `edv` declaration still runs over a
  descriptor-less winner), so a lost race does not surface to the caller. The
  lost race is detected by that re-read, whatever status the server answered the
  loser with (a 412, or a 400 / 409 from the descriptor rules when the winner
  already installed key epochs). Against a server that ignores the precondition
  the create is an unconditional upsert with no pre-read: the loser of a race
  can overwrite the winner's display name, and the server merges the rest of the
  winner's description forward.
- `./sync`: `ensureSpaceAndCollection({ encryption: 'governed' })` over an
  existing collection whose `encryption` descriptor is client-written (no
  `history` member) throws `ValidationError`: such a collection cannot become
  log-governed, and the caller's log create would otherwise fail later with the
  server's `encryption-immutable` 409.
- `ensureSpaceAndCollection` skips the policy read on a collection it just
  created (nothing to heal), so a public create costs one request less.

- `./log`: `resourceLogStore` over a Resource reads the log through
  `getWithEtag({ as: 'text' })` instead of mapping the decoded `Json | Blob`
  value to text itself. The content-type to value rule and its text projection
  now both live in the content layer. A log stored as JSON instead of JSON Lines
  is no longer refused with a `ValidationError` at read; it reads as a one-line
  log the library's verification then rejects.

## 0.52.0 - 2026-09-07

### Added

- `./edv`:
  `logGovernedDescriptorStore({ log, resolveController, pinStore, logId, signer? })`,
  the generic `EncryptionDescriptorStore` over any `ResourceLogStore`, moved
  down from `@interop/wallet-core`'s roster store: reads resolve to the log's
  verified head state through `@interop/vh-resource-log` under the caller's
  controller port and pin store; `replace` and `create` are signed appends
  (verified-head build, the library's pre-write pass, compare-and-swap,
  read-back and pin), with a lost race translated to `PreconditionFailedError`;
  `seal()` is the library's sealing sweep, reusing the log this instance last
  verified. Without `signer` the store is read-only (`create` absent, `replace`
  and `seal` refuse).
- `./edv`: `logGovernedCollectionDescriptorStore({ collection, ... })`, the
  pointer-following store over a Collection whose served `encryption` member is
  the point-state projection of its governing history log. A read fetches the
  Description and dispatches on `encryption`: absent resolves `null` (a fresh
  Collection that `create` makes log-governed with a signed genesis entry);
  present without `history` keeps the plain Collection Description behavior;
  present with `history` refuses a `history.method` other than
  `RESOURCE_LOG_METHOD` and a `history.resource` other than the Collection's own
  log URL before any fetch, reads through the generic store, and refuses a
  projection that does not JCS-equal the verified head's `state` after stripping
  `history`. Refusals are the library's `ResourceLogIntegrityError` /
  `ResourceLogContinuityError`, passed through unwrapped.
- `./edv`: `readGovernedEpochConfiguration`, `EPOCH_CONFIGURATION_STATE_TYPE`
  (`WasEpochConfiguration`), and `toEpochConfigurationState`, moved down from
  `@interop/wallet-core` with the store.
- `Collection.historyLogUrl`: the absolute URL of the Collection's `/meta/log`
  sub-resource, the value a log-governed descriptor's `history.resource` names.
- `./edv`: `logGovernedCollectionDescriptorStore` returns a
  `LogGovernedDescriptorStore`, forwarding `seal()` to the generic store, so a
  governed Collection's log can be sealed past a membership change that no
  rotation appended for. `readGovernedEpochConfiguration` also returns the
  `controller` view the log was verified under, and the generic store's `read`
  carries the `verified` log beside the descriptor.

### Changed

- `ResourceCodec.encodeMeta` / `decodeMeta` now take an explicit metadata slot
  instead of an optional resource id: `encodeMeta({ custom, slot })` with
  `slot: { kind: 'resource', id } | { kind: 'collection' }` (`MetaWriteSlot`),
  and `decodeMeta(stored, slot)` where a resource slot's `id` may be omitted by
  a reader that does not know it (`MetaReadSlot`). The EDV codec binds and
  verifies the same `was.resource` / `was.collection` markers as before, so
  stored envelopes are unchanged; the slot is now stated by the caller rather
  than deduced from an absent argument. Third-party codecs implementing the seam
  must adopt the new signatures.
- `./edv`: `EdvCodec.decode` treats a decrypted document's `meta.encoding` as a
  closed set. Absent is JSON, `utf-8` and `base64` decode as before, and
  `chunked` keeps its route; any other present value (an unknown string, or a
  non-string) throws `EncryptionError` instead of returning `content` as JSON.
- `EncryptionProvider` gains an optional `canRoute({ scheme, encryption })`: the
  provider's pure answer to whether a declared descriptor can be routed as it
  stands. `Space.createCollection` consults it before pre-seeding the returned
  handle with the declared descriptor, instead of testing the scheme name in
  core; a provider without it routes every descriptor. The `edv` provider
  answers with the same rule its descriptor guard enforces (epoch roster
  present, scheme version supported). A client with no provider now pre-seeds a
  rosterless `edv` declaration too, so a write through that handle fails closed
  rather than discovering the descriptor and writing plaintext.
- `EncryptionOverride` is now
  `(CollectionEncryption & { keys?: unknown }) | 'plaintext'`: a descriptor,
  optionally with inline keys, rather than a bare `{ scheme, keys? }`. The
  pre-seeded and forwarded descriptor no longer needs a cast.
- `Collection.declareIndex` and the recipient primitives' descriptor
  compare-and-swap now share one retry loop (`compareAndSwap` over a `CasStore`,
  internal). Both retry a lost race 3 times (`declareIndex` previously 4) and
  then throw a `PreconditionFailedError` naming the operation, with the last 412
  as its `cause`, where `declareIndex` previously rethrew the raw 412.
- `./sync`: `ensureSpaceAndCollection`'s late in-place `encryption` declaration
  (an existing collection without a descriptor) is a compare-and-swap against
  the description's `ETag`, via `describeWithEtag` and `replaceDescription`,
  instead of an unconditional `configure`. A lost race re-reads, and a
  descriptor a rival declared in between is adopted untouched rather than
  tripping `encryption-immutable`.
- `Collection.putHistoryLog` refuses (`ValidationError`, before any request) a
  call naming neither `ifMatch` nor `ifNoneMatch`: an unconditional PUT would
  replace the governing log wholesale, since the server checks the head-state
  transition and not chain continuity. `options` is no longer optional.
- `./log`: `resourceLogStore` throws `ValidationError` at construction when
  given neither `resource` nor `collection`, or both, instead of failing on the
  first read or silently preferring the Resource. A served log with an empty
  body reads as absent (`null`) rather than throwing the library's parse
  refusal; under a held pin the library still refuses it as a rollback.
- `./edv`: the generic store's `create` is `@interop/vh-resource-log`'s
  `createResourceLog` (a lost race, however it was lost, is reported as
  `PreconditionFailedError` 412), instead of a local restatement of it.

### Fixed

- `ensureSpace` and `ensureSpaceAndCollection` no longer thread the `null` they
  read into the create's `configure`, so the create merges against the re-read
  inside `configure` rather than a read one round trip older. This narrows
  (without closing) the window in which a concurrent create of the same Space or
  collection lost its `type` array or `backend`; closing it needs a
  create-if-absent precondition the server does not honor on those endpoints
  yet. The update paths, and the Space ensure skipped via `spaceDescription`,
  are unchanged.
- `./edv`: `logGovernedCollectionDescriptorStore` read the Description and the
  log in two requests, so a concurrent append landing between them made the
  served projection mismatch the verified head and threw
  `ResourceLogIntegrityError`, which the recipient CAS loops do not rebase on. A
  projection equal to an earlier entry's state is now `PreconditionFailedError`
  (412); only a projection matching no entry is an integrity refusal.
- `./edv`: a `replace` on the same `logGovernedCollectionDescriptorStore`
  instance right after its own `create` took the plain Description write path
  (the Collection was now log-governed), which the server refuses with
  `ConflictError`. A create clears the observed Description, so the next replace
  re-reads and appends.
- `./edv`: both Collection descriptor stores forward `generator` and
  `generatorOrigin` on a point-state replace, beside `name` and `backend`, so a
  key rotation no longer drops the app attribution under replace semantics.
- `./edv`: `logGovernedCollectionDescriptorStore.read` resolves `null` for a
  served `"encryption": null` instead of throwing a `TypeError`.
- `./edv`: `seal()` recorded the current controller view beside a log the sweep
  handed back unverified (nothing to seal), pairing the two; the view is now
  recorded only for a log the sweep read or appended.
- `Collection.getHistoryLog` throws `ValidationError` for a log served under a
  JSON content type (whose body the HTTP client has already parsed) instead of
  an opaque "Body is unusable" `TypeError`.

## 0.51.0 - 2026-09-07

### Added

- `Collection.getHistoryLog()` /
  `putHistoryLog(body, { ifMatch | ifNoneMatch })`: the Collection's governing
  history log at its `/meta/log` sub-resource (the backend's
  `governed-history-logs` feature), read verbatim with its ETag and written
  whole as `text/jsonl` under a precondition. The guarded create declares the
  Collection log-governed; the server then derives its served `encryption`
  member from the log head's `state`.
- `./log`: `resourceLogStore({ collection })`, the store port over a
  Collection's governing history log, beside the existing
  `resourceLogStore({ resource })` form.
- `./paths`: `collectionLog(spaceId, collectionId)`.
- The `encryption-history-log-governed` problem type (409, a direct `encryption`
  write on a log-governed Collection) maps to `ConflictError`.

### Fixed

- An encrypted-collection `put(id, data)` with no `ifMatch` / `ifNoneMatch` went
  out with no `If-Match` at all, so two updates racing off the same version both
  landed instead of one getting 412. The handle's empty precondition object was
  taken as the caller's baseline and displaced the pin the codec derives from
  its pre-read; an empty precondition now names no baseline. Regressed in
  0.42.0.

## 0.50.0 - 2026-09-07

### Changed

- `./sync`: `parseEtag` reads the revision as the integer after the last `.` in
  the validator, since the server now emits `"<generation>.<version>"`. The
  quoted `ETag` is opaque and is echoed verbatim for `If-Match` /
  `If-None-Match` rather than rebuilt from a number.
- `./sync`: `WireDoc` (the shared `ChangeDocument`) now carries the Resource's
  current content `etag` and `/meta` `metaEtag`, quoted as the server emits
  them, so a replication driver sends `If-Match` from feed state without a
  `get()` per Resource. Requires `@interop/storage-core@0.11.0` and a server
  that surfaces the validators on the `changes` feed.
- `./sync`: a write whose response carries no `ETag` acks `{ version: 0 }` with
  no `etag`, the shape of a backend that does not version resources. The port no
  longer re-reads the resource to fill in the ack, since a re-read could hand
  back a concurrent writer's validator as this write's own.
- `./sync`: `get()` keeps `metaEtag` whenever the `/meta` read returned one,
  even when no revision number parses out of it; `putMeta` likewise acks
  whenever the response carried an `ETag`.
- `./sync`: `parseEtag` requires a `.` and a run of decimal digits after it; a
  bare `"3"`, `"g.1e2"`, or `"g.+5"` parses to `undefined`.

## 0.49.0 - 2026-09-05

### Added

- `./sync` exports four `err.name` predicates for the errors a replication path
  meets: `isSyncConflictError`, `isSyncNotFoundError`, `isSyncAuthError`, and
  `isUnknownEpochError`. They match the name string rather than the class,
  because each error is raised inside a seam the consuming app injects and that
  seam can resolve to a second copy of this package. Reading a property off the
  matched value, `err.status` on an auth error, is the intended shape
  (`decisions/0001-cross-package-errors-match-by-name.md`). The first three of
  the four move here from `@interop/wallet-core/sync`, beside the classes that
  assign the names they match; `isSyncAuthError` is new.
- `./sync` exports the `SyncStatus` type
  (`'idle' | 'syncing' | 'synced' | 'error'`), the closed vocabulary a
  replication driver reports one feed's state through. It moves here from
  `@interop/wallet-core/sync` so the engine and the driver share one owner.

### Changed

- The sync port classifies through the client's own error mapper instead of
  switching on raw HTTP status. `WasSyncConflictError` and
  `WasSyncNotFoundError` now carry the server's `problem+json` fields (`type`,
  `title`, `details`, `requestUrl`) and a `cause`, as does `WasSyncAuthError`,
  and a status the port has no signal for (a 500, a 507 quota-exceeded) leaves
  the subpath as the typed `WasError` subclass for that status rather than a raw
  ky error. The port still moves stored bodies verbatim; it bypasses the codec,
  not the error mapper.

## 0.48.1 - 2026-09-05

### Changed

- Update to latest ecdsa and eddsa key deps.

## 0.48.0 - 2026-09-05

### Added

- `Collection.documents()`: the collection's current live JSON documents, bodies
  included, read by walking the `changes` feed to its `null` checkpoint, one
  request per page (default `limit` 1000). Pages reduce to the latest state per
  id; tombstones drop it. Entries come back as the feed served them (raw `data`,
  `epoch` / `version` / `createdBy`). Returns `null` for a missing or invisible
  collection on the first page; a later-page 404 throws. `ChangeDocument`,
  `ChangesPage`, and `ChangesCheckpoint` are re-exported from the package root.

### Changed

- `Collection.changes()` throws a `WasServerError` on a 2xx page with no JSON
  body and on a live entry with no `data` (a server-side read fault), instead of
  passing them through. Its doc now states that only a `null` checkpoint ends
  the feed; a page shorter than `limit` does not.
- `removeRecipient` takes `recipientId: string | string[]`. Several readers
  retire in one rotation (one fresh epoch and one pull-axis run), the same shape
  `replaceRecipient`'s `retire` already had. An empty array is a
  `ValidationError`.
- Run escrow crypto concurrently and dedupe small helpers.

## 0.47.0 - 2026-09-01

### Added

- `Space.deleteWithOutcome()`, beside the unchanged `Space.delete()`. It sends
  the same `DELETE /space/{id}` under the capability the handle was opened with,
  but reports `{ outcome: 'deleted' | 'not-found' }` instead of resolving void:
  a 404 is reported as `'not-found'` rather than swallowed as an idempotent
  success. Other errors still throw the mapped `WasError`. For a caller running
  a deletion ceremony that needs to know whether the request removed anything.

## 0.46.2 - 2026-09-01

### Added

- `KeyUnwrapError` is exported from the `/edv` subpath, beside the
  `UnknownEpochError` it is dispatched against. The two are what a caller
  scanning rows tells apart -- an epoch the descriptor does not list at all
  versus one it lists but this reader holds no key for -- and only the second
  was reachable from the subpath that ships the cipher raising them, so a
  consumer had to import half the pair from the package root.

## 0.46.1 - 2026-08-29

### Changed

- Import `EddsaJcs2022` from `@interop/ed25519-signature/eddsa-jcs-2022` rather
  than the package root (removes `@interop/jsonld`, `rdf-canonize`, and context
  weight).

## 0.46.0 - 2026-08-29

### Changed

- `WasClient.fromSigner` signs delegation proofs with `eddsa-jcs-2022`
  (`EddsaJcs2022`) instead of `Ed25519Signature2020`. JCS canonicalization is
  plain JSON, so delegating no longer runs URDNA2015 and no longer needs a
  JSON-LD document loader to serve the suite's context at signing time.
  Invocations are unaffected -- they ride HTTP signatures, not proofs.
- The README's hand-built `ZcapClient` example passes `EddsaJcs2022` as its
  `SuiteClass`, matching what `fromSigner` does.

### Notes

- The suite is fixed rather than a `fromSigner` option. A caller needing a
  different one builds the `ZcapClient` and passes it to the constructor, which
  is the primary form.
- A server must verify `eddsa-jcs-2022` before a client on this version reaches
  it. Verifying both suites is what lets a chain mix them across its links,
  which a fleet upgrading at its own pace produces.
- One transition direction does not work on default settings: a client still on
  `Ed25519Signature2020` cannot re-delegate a JCS-signed parent, because
  URDNA2015 expands the parent embedded in `proof.capabilityChain` and neither
  ezcap's auto-loader branch nor jsigs' strict loader serves the data-integrity
  context. It fails at signing time on that client, before any server sees the
  chain. The fix is on the old client -- a loader that serves that context, or
  the suite bump. `test/node/delegation-suite.test.ts` pins it.

## 0.45.0 - 2026-08-28

### Added

- `ensureSpace` (`/sync`): the Space half of `ensureSpaceAndCollection`, split
  out so a caller provisioning several collections into one Space ensures it
  once. Returns the Space Description, existing or just written.
- `ensureSpaceAndCollection` takes an optional `spaceDescription`. Supplying the
  description `ensureSpace` returned skips the Space half entirely; its `id`
  must name the Space being provisioned, or it throws `ValidationError`.
- `Space.configure` and `Collection.configure` take an optional `current`
  description. The merge and the fail-closed unreadable-description check run
  against it instead of a second `describe()` round trip. `null` is a supplied
  answer (the caller read it and found the target absent or unreadable);
  omitting the member is what asks for the read.

### Changed

- `ensureSpaceAndCollection` threads the description it reads into `configure`,
  so provisioning a collection costs one describe rather than two.

## 0.44.5 - 2026-08-22

### Changed

- Update to `@interop/vh-resource-log@0.4.1`.

## 0.44.4 - 2026-08-22

### Fixed

- `casUpdateDescriptor` (`initRecipients`, `addRecipient`, `removeRecipient`)
  now recognizes the compare-and-swap conflict by
  `err.name === 'PreconditionFailedError'` as well as `instanceof`, so a
  conflict minted by a consumer's own copy of `@interop/was-client` (a tree that
  resolves the package twice) still rebases instead of failing the recipient
  change.
- The first `meta()`, `setName()`, `setTags()`, or `declareIndex()` call on a
  blinded-index collection now costs one `GET /meta` and one decrypt instead of
  two: `CodecHolder` hands the metadata snapshot its codec resolution already
  read to the call that triggered it. Later reads always fetch fresh. A
  malformed (non-JSON) `/meta` response now throws `WasServerError` during codec
  resolution instead of leaving the index schema silently empty.

## 0.44.3 - 2026-08-22

### Fixed

- `initRecipients` now adopts the winner's descriptor after losing the create
  (or compare-and-swap) race instead of refusing with the "already has key
  epochs" `ValidationError`. The refusal is kept for a store that already held
  epochs on the first read.

## 0.44.2 - 2026-08-22

### Changed

- Update to `@interop/vh-resource-log@0.3.0` (json-canonicalize 3.0.0).

## 0.44.1 - 2026-08-22

### Changed

- Update to `@interop/vh-resource-log@0.2.0`.

## 0.44.0 - 2026-08-22

### Changed

- **BREAKING**: The `./log` subpath is reduced to the WAS binding of
  `@interop/vh-resource-log`'s store port and now exposes exactly
  `LOG_CONTENT_TYPE` and `resourceLogStore`. The JSON Lines codec
  (`parseResourceLog`, `serializeResourceLog`, `serializeResourceLogEntry`), the
  `ResourceLogStore` port type, `confirmAppend`, and the re-exported wire types
  (`ResourceLogEntry` et al., `RESOURCE_LOG_METHOD`) moved to
  `@interop/vh-resource-log` and `@interop/storage-core`; import them from their
  owning packages.
- **BREAKING**: `LogNotConfirmedError` moved to `@interop/vh-resource-log` (same
  `name` string; it extends `Error` directly there, no longer `WasError`) and is
  no longer exported from the root entry.
- **BREAKING**: `resourceLogStore`'s `append` and `create` rethrow a lost
  compare-and-swap (a stale validator, or a lost guarded-create race) as the
  library's `ResourceLogConflictError`, with the transport's
  `PreconditionFailedError` as `cause`, instead of letting the 412 escape raw.
  Match it by `err.name` across package boundaries.

### Added

- Dependency on `@interop/vh-resource-log`, the Resource Log Profile's generic
  client side. The `./log` subpath is therefore no longer crypto-free (the
  library's graph includes `@interop/did-method-webvh` and `@noble/curves` --
  the hashing and proof kernel only, with no DID resolution); it stays off the
  `/edv` graph.
- An import-graph test (`test/node/import-graph.test.ts`) that walks the static
  imports of the `.`, `./paths`, `./log`, and `./sync` entries and fails if any
  reaches an `edv/` module (other than the crypto-free `edv/constants.ts`) or
  `@interop/edv-client`, `@interop/minimal-cipher`, or
  `@interop/x25519-key-agreement-key`. The core/encrypted split is by subpath,
  not by package; this makes the rule the module headers state an enforced one.
- ARCHITECTURE.md: a "Subpaths, not packages" subsection under Layering
  recording why the core/encrypted split stays within one package and when to
  revisit; the Layering map now lists all five entry points and the `src/log/`
  subpath; invariant 8 names the import-graph test.

## 0.43.0 - 2026-08-22

### Changed

- `EdvCodec` takes an optional `transportFactory` in place of `spaceId`. The
  codec needed a Space id only to build the `WasTransport` its chunked-stream
  paths drive, so the two builds with no server behind them
  (`createEdvDocCipher`, `createEdvEncryptOnlyDocCipher`) passed a placeholder
  `'local'`. They now pass no factory at all, and a chunked read or write on
  such a codec is refused rather than relying on guards elsewhere to keep a
  fabricated `/space/local/` route off the network. Executing a chunked write
  plan directly on such a codec raises `NotSupportedError` naming the missing
  route. The `DocCipher` seam itself refuses earlier: its `encrypt` and
  `encryptUpdate` reject a chunked plan with `ValidationError`, and a chunked
  read without a request context raises the existing `EncryptionError`.
  `createEdvEncryption` supplies the factory, so the server-backed path is
  unchanged. New exports: `wasTransportFactory` and the `CodecTransportFactory`
  type.

- `EdvCodec.encode` serializes the envelope wire bytes lazily:
  `EncodedWrite.body` is now a memoizing getter, so a local-replica encrypt
  (which takes the object form from `EncodedWrite.envelope`) no longer pays a
  full stringify plus UTF-8 encode on every write. The HTTP write path is
  unchanged, and a spread or a structured clone of the encoded write still
  carries the same `body` bytes.

## 0.42.0 - 2026-08-21

### Fixed

- `Resource.put({ ifMatch })` / `put({ ifNoneMatch })` now applies on an
  encrypted collection. The write path forwards the caller's precondition to the
  codec, which pins the write to that baseline instead of to the ETag its own
  pre-read observed -- previously the caller's compare-and-swap guard was
  dropped and the write silently degraded to last-write-wins. A precondition the
  pre-read already contradicts fails locally with `PreconditionFailedError`
  (412) before the write is sent.

### Changed

- `ResourceCodec.encode` receives the caller's `precondition` alongside
  `current` on a codec that sets `conditionalWrites`.
- `resourceDescriptorStore` and `resourceLogStore` work on an encrypted
  collection, not only a plaintext one. On an encrypted host the resource must
  be created under an id the codec mints.
- `ensureSpaceAndCollection` propagates typed errors (`AuthRequiredError`,
  `NotFoundError`, `ConflictError`, `WasServerError`) instead of flattening
  every provisioning failure into a bare `Error`, so a caller can tell a revoked
  grant from a missing Space. Untyped failures are still wrapped with the same
  contextual message.
- Building an EDV cipher rethrows `KeyUnwrapError` rather than a bare `Error`,
  restoring the documented fail-closed contract.
- `BackendFeatures` no longer lets a slow failing probe clear a newer in-flight
  feature-probe memo.
- `Collection.find()` decrypts a page of results concurrently rather than one at
  a time. On a page where a document fails to decrypt, the surfaced error is now
  the first to reject rather than the lowest-indexed one.
- Escrowing readers into a collection unwraps the owner's epoch and
  blinded-index secrets once per roster instead of once per incoming reader, and
  `removeRecipient`'s capability revocations run concurrently.
- `insertResource` drops its unused `precondition` option (internal).

## 0.41.0 - 2026-08-20

### Changed

- `replaceRecipient` accepts one or several incoming recipients
  (`recipient: RecipientPublicKey | RecipientPublicKey[]`): each is escrowed
  into every epoch and wrapped into the fresh epoch, still one descriptor write.
  Single-recipient calls are unchanged.

## 0.40.2 - 2026-08-19

### Changed

- Update to latest `@interop/ezcap@7.4.3`.

## 0.40.1 - 2026-08-19

### Added

- `spaceItems` (`/space/:spaceId/`, trailing slash) is exported from the
  `/paths` subpath -- the `invocationTarget` builder for a subtree-scoped Space
  delegation.

## 0.40.0 - 2026-08-19

### Added

- `Space.configure` accepts a `type` array for the Space Description (typed
  auxiliary Spaces). Sent on the create PUT; on an update the current
  description's `type` is re-sent unchanged (the server treats it as immutable
  after creation).

## 0.39.2 - 2026-08-18

### Changed

- Update to latest `@interop/data-integrity-core@8.7.1`.

## 0.39.1 - 2026-08-16

### Changed

- Pin `json-canonicalize` to exactly 2.0.0: the 2.0.1 publish is broken (its
  dist files are missing), and the pin keeps consumers resolving through this
  package from picking it up.

## 0.39.0 - 2026-08-15

### Added

- `createEdvEncryptOnlyDocCipher` (`/edv`): an encrypt-only `DocCipher` built
  from a collection's encryption descriptor alone, with no key-agreement secret.
  Writes seal to the write epoch's public key, reconstructed from the
  descriptor's `currentEpoch` (the epoch id is that key's did:key), producing
  envelopes shaped exactly like the multi-recipient build's; `decrypt` refuses
  with the new typed `EncryptOnlyCipherError` (a subtype of `EncryptionError`,
  stable `name` for cross-copy dispatch). This is the build for a writer that
  holds only a recipient's public half, e.g. re-sealing a keyring-style record
  to a recovery code's unlock key the writer can never open.

### Fixed

- An update through the EDV codec carries the prior envelope's blinded `indexed`
  entries forward. A cipher without the blinding key (the encrypt-only build, or
  a reader without the descriptor's `hmac`) previously rewrote them to `[]`,
  silently dropping the record from `collection.find()`.
- A malformed key-epoch id in `encryptOnlyEdvCodec` now throws a typed
  `EncryptionError` instead of a plain `Error`.
- The metadata `custom` input is typed as it is stored: `encodeMeta` (the codec
  seam and both implementations) and `Collection.setMeta` accept the new
  `ResourceMetadataCustomInput`, which admits extra members such as the
  Collection-level `indexSchema` without a cast while keeping `name` / `tags`
  checked at their stored types (the internal `declareIndex` cast is gone, and
  the test suite typechecks again).
- `pnpm test` now runs a `typecheck` step (`tsc -p tsconfig.dev.json`), which
  the chain previously lacked.

## 0.38.2 - 2026-08-13

### Fixed

- `hmacKeyFromSecret` (and so `resolveHmacKey`) rebuilds the blinded-index key
  from its raw secret bytes (`SHA256HMACKey.fromSecret`, a WebCrypto
  `raw`-format import) instead of synthesizing an `oct` JWK, fixing envelope
  decrypt on React Native's Hermes, where a minimal `crypto.subtle` shim
  supports only raw-format HMAC imports.
- `@interop/data-integrity-core` `^8.5.0`.

## 0.38.1 - 2026-08-13

### Fixed

- `Blob` reads now fall back to `FileReader` when `text()` / `arrayBuffer()` are
  absent, fixing crashes on React Native (whose `Blob` implements neither) in
  the resource-log read path and the EDV codec's inline byte path.

## 0.38.0 - 2026-08-13

### Changed

- **BREAKING**: Renamed the resource-log format identifier, following
  `@interop/storage-core` 0.9.0: the constant re-exported from the `/log`
  subpath is now `RESOURCE_LOG_METHOD` (was `WAS_RESOURCE_LOG_METHOD`), and its
  value is now `resource-log:0.1` (was `was-resource-log:0.1`). Existing logs
  carry the old `method` value in their genesis parameters.
- `@interop/storage-core` `^0.9.0`.

## 0.37.0 - 2026-08-13

### Added

- `hasKeyEpochs` and `epochRostersEqual`, exported from the `./edv` subpath: a
  crypto-free predicate for whether a `CollectionEncryption` descriptor carries
  a usable key-epoch roster (string `currentEpoch` plus a non-empty `epochs`
  list), and a comparator for roster identity (equal `currentEpoch` plus the
  same epoch ids in the same order). The comparator ignores recipient sets, so
  adding or removing a reader within an existing epoch is not a roster change.

## 0.36.0 - 2026-08-12

### Added

- `collection.add()` on an encrypted collection now routes a binary payload over
  `maxBlobBytes` to the chunked-stream path instead of throwing: one EDV
  document plus its chunk resources, read back transparently by `get()`. Needs
  the backend's `chunked-streams` feature, checked before the first write; the
  new `NotSupportedError` is thrown otherwise. `maxBlobBytes` is now a routing
  threshold rather than a hard cap.
- `createEdvEncryption({ chunkSize })` sets the size of each encrypted chunk a
  routed write emits (default 1 MiB).
- The codec seam gained the multi-request escape hatch that routing rides on:
  `codec.encode` may return a `ChunkedWrite` plan instead of an `EncodedWrite`
  (`isChunkedWrite` discriminates them), and both `execute` and `codec.decode`
  take a `CodecRequestContext` (the handle's signed request primitive plus its
  memoized backend-feature probe). Exported from the root entry point along with
  `CodecWrite`.
- `WasTransport` accepts an already-memoized `features` probe and per-write
  `documentHeaders`, so a caller can share a handle's backend probe and stamp
  `Key-Epoch` on document writes.
- Sync-path writes can now emit blinded `indexed` entries: `createEdvDocCipher`
  accepts an optional `meta` input (the collection's stored `/meta` value; its
  encrypted `custom` envelope holds the persisted index schema) and returns an
  `EdvDocCipher` with an `applyMeta({ custom })` method that installs a schema
  declared mid-session. With the schema installed, envelopes pushed through the
  sync port carry the same blinded index tokens as Collection-handle writes, so
  `collection.find()` sees them. Without it, behavior is unchanged (no `indexed`
  entries). Note `collectionId` must be the collection's real WAS id: the
  metadata envelope is AEAD-bound to it, and `applyMeta` refuses an envelope
  bound elsewhere.

### Changed

- `ResourceCodec.encode` returns `CodecWrite` (`EncodedWrite | ChunkedWrite`)
  and `ResourceCodec.decode` takes an optional third argument. An implementation
  returning an `EncodedWrite` and ignoring the argument is unaffected.
- `EdvCodec`'s constructor requires `spaceId` (the chunked path addresses
  documents and chunks itself). `createEdvEncryption` supplies it; only a caller
  constructing `EdvCodec` directly is affected.
- `put(id, data)` with a payload over the threshold throws `ValidationError`
  naming `add()`: auto-routing is an insert-path affordance. A content-addressed
  collection (`idDerivation: 'content'`) likewise refuses a chunked write, since
  the document is stored twice and no single ciphertext derives its id.
- `CodecRequestContext.features` is the handle's `FeatureProbe` itself (exported
  from the root entry point) rather than a bare token-list thunk, so a codec can
  tell an unreadable collection descriptor apart from a backend that lacks the
  feature and name the right cause in its gate error.
- `WasTransport` exposes `lastDocumentWrite` (the id and ETag of the last
  document PUT) and a `deleteDocument` helper, and throws the typed
  `NotSupportedError` class instead of a bare renamed `Error`.
- An over-threshold `Blob` is routed on its `size` and streamed via
  `blob.stream()` instead of being buffered whole before the threshold check.

### Fixed

- Chunked reads trust only AEAD-authenticated envelope fields: routing to the
  chunk-reassembly path keys off the sealed `meta.encoding` marker (never the
  server-controlled cleartext `stream`), and chunk resources are addressed by
  the envelope's sealed `was.resource` id (never the cleartext document id), so
  a malicious server can neither substitute another document's chunks nor mask
  an ordinary document's sealed content behind forged chunk fetches.
- A chunked write that fails mid-stream now best-effort deletes the orphaned
  document stub before rethrowing (with `cause`), instead of leaving an
  undecryptable entry that `list()` shows and `get()` throws on.
- Requests issued by a chunked write plan go through the typed error mapping, so
  a missing collection surfaces as `NotFoundError` as documented rather than a
  raw transport error.
- The sync-path document cipher refuses an over-threshold binary with a
  `ValidationError` naming the unsupported single-request path, instead of a
  misleading generic error.

## 0.35.1 - 2026-08-12

### Added

- The `/sync` subpath additionally re-exports `KeyUnwrapError` and
  `EncryptionError`, so a crypto-free sync consumer can classify the membership
  signal without importing the `/edv` entry.

### Changed

- Decrypt routing now tells the two unroutable-envelope cases apart. An envelope
  stamped with an epoch the Collection Description does not list still throws
  `UnknownEpochError` (the stale-descriptor signal: re-read the descriptor and
  rebuild the cipher). An envelope whose epoch the descriptor lists but wraps to
  no key this reader holds (it was never a recipient of that epoch, or it was
  removed and the epoch rotated) now throws `KeyUnwrapError` instead, since a
  descriptor refresh cannot help there. Previously both cases threw
  `UnknownEpochError` (since 0.27.1). Note `KeyUnwrapError` is a subtype of
  `EncryptionError`, so `catch (EncryptionError)` fail-closed handling now also
  catches this case, which `UnknownEpochError` (a plain `Error`) escaped.
  `EdvCodec`'s constructor takes the new required `epochIds` option (every epoch
  id the descriptor lists); `createEdvEncryption`'s `codecFor` supplies it.

## 0.35.0 - 2026-08-12

### Added

- Collection-level metadata, mirroring the Resource `/meta` pair:
  `collection.meta()` (reads `CollectionMetadata`, `null` on a miss),
  `collection.setMeta({ custom }, { ifMatch, ifNoneMatch })` (a full replacement
  of `custom`; `PreconditionFailedError` on a failed precondition), and the
  read-then-CAS sugar `collection.setName(name)` / `collection.setTags(tags)`,
  each preserving the other property and pinned to the metadata's own etag. The
  Collection `/meta` ETag (`metaVersion`) is independent of the Collection
  Description's ETag and of every Resource's versions.

  Requires the Collection's server to implement the Collection metadata endpoint
  (a server without it answers `501`, surfaced as `NotImplementedError`);
  implemented by was-teaching-server 0.21.0.

  On an encrypted Collection the user-writable `custom` (`name` / `tags`) rides
  the codec's `encodeMeta` / `decodeMeta` envelope exactly as at Resource level,
  so the server never sees plaintext `name` / `tags`. The collection-level
  envelope binds the scheme version, the key epoch, and the collection id
  (`was.collection`) in place of a resource id. `setMeta` sends the sealing
  epoch as the PUT body's top-level `epoch` stamp; a plaintext collection sends
  none.

- `collectionMeta(spaceId, collectionId)` path builder, exported from the
  `./paths` subpath.
- Re-export the `CollectionMetadata` type from `@interop/storage-core`.
- `ResourceCodec.encodeMeta`'s result gained an optional `epoch` member -- the
  key-epoch id the metadata envelope sealed under. Absent for the identity
  codec.

- Blinded-index key distribution for encrypted Collections: the `encryption`
  descriptor gained an `hmac` member (key `id`, `type`, and the 32-byte secret
  wrapped once per recipient with the same `ECDH-ES+A256KW` wrap the epoch
  secrets use). `ensureFirstEpoch({ blindedIndex: true })` mints and installs it
  alongside epoch[0] -- at provisioning or never, since blinded tokens must
  compare across the Collection's whole history -- and `addRecipient` /
  `removeRecipient` / `replaceRecipient` carry the roster edit in the same
  conditional descriptor write. New `src/edv/hmacKey.ts` exports `mintHmacKey`,
  `hmacKeyFromSecret`, `resolveHmacKey`, `HMAC_KEY_TYPE` and the `BlindingKey`
  type; `EdvKeys` gained an optional `hmac` override for a keystore that
  custodies the key itself. A removed recipient keeps the key (it never
  rotates), a documented revocation asymmetry.

- Content search for encrypted Collections:

  - `collection.declareIndex({ attribute, unique })` declares an attribute
    searchable. The declaration is persisted in the Collection's encrypted
    metadata envelope (under `custom.indexSchema`), so every recipient discovers
    it rather than re-declaring it per app; concurrent declarations reconcile
    against the `/meta` ETag with a bounded retry. Redeclaring an attribute with
    different uniqueness throws `ValidationError`.
  - `collection.indexes()` reads that schema (attribute, `unique`, and the
    `addedIn` revision -- declarations are prospective, so documents written
    earlier are unindexed until rewritten).
  - `collection.find({ equals | has, count, limit, cursor })` blinds the terms
    client-side, posts the `blinded-index` profile to the Collection `/query`
    endpoint, and decrypts the returned envelopes -- resolving to
    `{ items, hasMore, cursor? }` (the new `FindPage` type) or `{ count }`.
    Searching an attribute the schema does not declare throws `ValidationError`
    instead of silently matching nothing.
  - Codec-path writes now emit blinded `indexed` entries alongside the JWE once
    the schema declares an attribute, matching what `EdvClientCore` documents
    carry. The metadata envelope stays un-blinded.
  - `ResourceCodec` gained an optional `indexing` capability (`applySchema` /
    `schema` / `buildQuery`, with the `CodecIndexing`, `IndexSchema`,
    `IndexDeclaration` and `BlindedQuery` types). The identity codec does not
    implement it, so `declareIndex` / `find` on a plaintext Collection throw.
    Resolving a codec for a Collection whose descriptor declares a blinding key
    now reads the Collection `/meta` slot once to load the schema.

### Changed

- Update to latest `@interop/storage-core@0.8.0`.
- `meta` is now a reserved Resource id: `collection.resource('meta')` throws,
  since `/space/{spaceId}/{collectionId}/meta` is the Collection metadata
  endpoint.
- Breaking, encrypted Collection metadata: the collection-level `custom`
  envelope now binds the collection id as `was.collection`, and the decode side
  requires it -- a `/meta` envelope with no `was.collection`, or one naming a
  different collection, is refused with `IntegrityError`, as is a
  collection-bound envelope served in a Resource's slot (checked before any
  resource-id comparison). Collection metadata written by the earlier surface,
  whose envelope bound only the scheme version and key epoch, is refused by this
  verification and must be rewritten.
- `EdvCodec`'s constructor takes `collectionId` as a required option (it is the
  value bound into `was.collection`); `createEdvEncryption`'s `codecFor` already
  supplied it.

## 0.34.0 - 2026-08-11

### Added

- New `./paths` subpath entry exporting the WAS URL grammar as standalone
  functions: `spacePath`, `collectionPath`, `collectionItems`,
  `collectionQuery`, `resourcePath`, `resourceMeta`, `toUrl`, `parseSpacePath`,
  `parseSpaceTarget` (with the `ParsedSpacePath` type), plus `rootCapabilityId`
  and `rootCapability` (now exported) for minting a target's `urn:zcap:root:`
  capability in id or object form.
- `createWasSyncPort` accepts an optional `capability`, a delegated zcap invoked
  on every request the port makes -- the `changes` pull, `putContent`,
  `putMeta`, `deleteContent`, and both reads behind `get`. Omitted, requests
  invoke the client's own root capability as before.
- `createWasSyncPort` accepts an optional `mapAuthErrors` (default `false`).
  When on, `401` / `403` / the `404` a WAS server returns when it masks an
  authorization failure map to the new `WasSyncAuthError` (a subtype of
  `AuthRequiredError` carrying the HTTP `status`), so a replica can distinguish
  an expired or revoked grant from a transient failure. Two paths keep their
  `404` semantics: `deleteContent` resolves (an idempotent delete) and `get`
  resolves `null` (absent or tombstoned), as does a missing `/meta` document.
- `errorMessage(err)` -- normalizes a caught value to a display string; exported
  from the `/sync` subpath alongside `errorStatus`.

### Changed

- `WasSyncPort.putMeta` takes `custom` as optional: omitting it writes the
  cleared state (`{}`), which is how a metadata clear replicates. Wire-identical
  to the previous body for every existing caller.
- `WasSyncPort.putMeta` returns the new `metaVersion` parsed from the write's
  `ETag` (`number | undefined`) instead of `void`.
- `WasSyncPort.deleteContent` returns `number | undefined`: it resolves
  `undefined` for the idempotent already-absent delete under `mapAuthErrors`.

## 0.33.0 - 2026-08-11

### Added

- Support for the optional Collection Description app-attribution fields
  `generator` (the DID of the application the collection was provisioned for)
  and `generatorOrigin` (the Web origin that DID was bound to at provisioning
  time). Both are accepted by `space.createCollection()`,
  `collection.configure()` (which also merges a stored value forward), and
  `collection.replaceDescription()`, and both stay writable after create so a
  wallet can backfill an existing collection. They are controller assertions
  carried verbatim: the client does not validate their shape, the server does.
- Re-export the `IDID` type from `@interop/data-integrity-core`, the type of
  `generator`.

### Changed

- Update to latest `@interop/storage-core@0.6.0`.

## 0.32.1 - 2026-08-10

### Changed

- Update to latest `@interop/storage-core@0.5.0`.

## 0.32.0 - 2026-08-10

### Changed

- **BREAKING**: Renamed the key-epoch write header from `WAS-Key-Epoch` to
  `Key-Epoch`, and the exported constant from `WAS_KEY_EPOCH_HEADER` to
  `KEY_EPOCH_HEADER` (the `/sync` subpath). Requires a server release that reads
  the new spelling; the header is not part of any stored artifact, so no data
  migration is involved.
- **BREAKING**: Removed `writeLogProjection` from the `/log` subpath: the
  Resource Log Profile no longer defines a point-state projection, so the log
  resource is the only serving of a governed resource.
- **BREAKING**: Retired the `epochsMac` epoch-configuration MAC stack-wide:
  `edv/epochMac.ts` is removed with its `/edv` exports (`computeEpochsMac` /
  `verifyEpochsMac` and the `CollectionEncryptionEpochsMac` re-export), the
  recipient operations no longer stamp the MAC on descriptor writes, and
  `resolveEpochKeys` no longer verifies it (the absent-MAC refusal and the
  `IntegrityError` MAC variants are gone). On a log-governed descriptor the
  MAC's coverage is a strict subset of chain verification (the entry proof
  covers the full epoch configuration and there is no read path around the
  verifier), and its classic gaps -- whole-configuration replay (the epoch pin's
  job) and fresh fabrication under a newly minted secret -- are gaps with or
  without it, so the residual value did not justify a permanently frozen wire
  construction computed on every roster write. Greenfield: no tolerance for
  MAC-bearing descriptors, no strip migration. The `epochsMac` member itself is
  removed from `CollectionEncryption` in `@interop/storage-core`.

## 0.31.0 - 2026-08-10

### Added

- The `@interop/was-client/log` subpath: transport for resource logs (the App
  Connect spec's Resource Log Profile) -- strict JSON Lines parse/serialize, the
  `ResourceLogStore` seam with its WAS Resource adapter (read-with-etag,
  compare-and-swap append, guarded genesis create), the read-back
  `confirmAppend` helper (throws the new `LogNotConfirmedError` when an acked
  append is missing from the served history), and the point-state projection
  writer `writeLogProjection`. Crypto-free; the wire types come from
  `@interop/storage-core` and are re-exported.

### Changed

- **BREAKING**: Retired the detached epoch-configuration signature:
  `epochsSigPayload`, the `EpochsSigner` type, and the `signEpochs` option on
  `ensureFirstEpoch` / `initRecipients` / `removeRecipient` / `replaceRecipient`
  are removed, along with the `CollectionEncryptionEpochsSig` re-export. A
  resource-log entry's Data Integrity proof now covers the epoch configuration;
  `epochsMac` stays as the one guard that travels with the point-state
  projection.
- **BREAKING**: `@interop/storage-core` `^0.4.0` (drops the `epochsSig`
  descriptor member; adds the resource-log wire types and the `type` / `history`
  members on `CollectionEncryption`).

## 0.30.0 - 2026-08-10

### Changed

- **BREAKING**: Closed the last two single-era reader tolerances. A
  `currentEpoch`-holding reader now refuses a descriptor without `epochsMac`
  (previously an absent MAC was accepted as a legacy descriptor), and the
  envelope `was` binding check refuses a `was.v` that is missing or not a number
  (previously only a numeric `was.v` greater than the client's scheme version
  was refused).

## 0.29.2 - 2026-08-10

### Changed

- `ensureFirstEpoch` reads the descriptor before minting: the fresh epoch key
  and its recipient wraps are generated only when no epoch-bearing descriptor
  exists yet, and a minting call reuses the staged epoch across compare-and-swap
  retries instead of re-minting per attempt. Adoption and create-loss behavior
  are unchanged.

## 0.29.1 - 2026-08-10

### Added

- `/sync` re-exports `UnknownEpochError` alongside the other sync error signals,
  so a crypto-free sync consumer can `instanceof`-match the stale-descriptor
  decrypt signal without importing the `/edv` crypto graph.

## 0.29.0 - 2026-08-09

### Changed

- **BREAKING**: Epoch-from-birth. Every encrypted collection's descriptor
  carries a key-epoch roster from creation, and that roster is the EDV codec's
  one routing rule: `codecFor` refuses an `edv` descriptor without epochs
  fail-closed instead of building a single-recipient cipher sealed straight to
  the reader's key-agreement key. The single-recipient era, and with it the dual
  cipher path, is eliminated.
- **BREAKING**: The `was.epoch` envelope binding is unconditional. Every
  envelope -- metadata envelopes included, which now bind the epoch too -- must
  carry the `was` protected-header parameter with the epoch it sealed under,
  checked against the decrypting key's epoch on every read. The "no `was` member
  = legacy envelope, accept" carve-out is removed.
- **BREAKING**: The pre-epoch read tolerance (restored in 0.28.1) is removed:
  the reader's own key-agreement key is never a read candidate; reads route
  through resolved epoch keys only. No deployments exist, so no stored envelopes
  depend on the tolerance.
- **BREAKING**: `createEdvDocCipher` requires its `encryption` descriptor, and
  `EdvCodec`'s constructor requires `readKeys` and `writeEpoch`.
- `Space.createCollection` no longer pre-seeds the returned handle's encryption
  override from a rosterless `'edv'` declaration (an override is fixed at handle
  construction, so it would pin the handle to a permanently fail-closed codec);
  such a handle falls back to descriptor discovery, which resolves the roster
  once `ensureFirstEpoch` installs it. An epoch-bearing declared descriptor is
  still pre-seeded.

### Added

- `./edv` exports `ensureFirstEpoch`: the provision-time descriptor install.
  Create-if-absent through the descriptor-store seam, it mints a fresh random
  epoch[0], wraps it to the initial recipients, and stamps `epochsMac` (and
  `epochsSig` when a signer is supplied); a descriptor already carrying epochs
  -- including the winner's after a lost create/CAS race -- is returned for
  adoption, never overwritten. `ensureSpaceAndCollection` stays crypto-free
  (container ensure only); this is the EDV-bearing second step of encrypted
  collection provisioning.

## 0.28.1 - 2026-08-09

### Fixed

- The permanent pre-epoch read tolerance, dropped by 0.27.1's decrypt-routing
  refactor, is restored inside the unified codec: on a collection with key
  epochs, the reader's own key-agreement key is again a (last-resort) read
  candidate, so an envelope sealed straight to it before the collection's first
  epoch existed keeps decrypting indefinitely. Without this, the first share of
  a collection (a fresh `initRecipients` roster) made every pre-share envelope
  unreadable to its own owner -- and content-addressed envelopes cannot be
  re-encrypted in place. The tolerance covers only the reader's OWN key: a
  pre-epoch envelope sealed to someone else's key is still unroutable
  (`UnknownEpochError`, whose message now matches the behavior again). Writes
  are unchanged (always under `currentEpoch`), as is the `was.epoch` binding
  check.

## 0.28.0 - 2026-08-09

### Changed

- **BREAKING**: `ensureSpaceAndCollection` is now non-clobbering,
  create-if-absent: it describes the Space and the collection first and only
  configures what is missing. An existing Space description (name and
  controller), an existing `encryption` descriptor (which may carry appended key
  epochs), and an existing access policy are never overwritten; `controllerDid`,
  `spaceName`, and `collectionName` apply only at creation. An existing
  descriptor-less collection still gets the late in-place `edv` declaration, and
  a public collection's world-read grant is set only when its policy does not
  already say public. On a fully settled Space the call issues only reads, so
  any controller-tier client -- including one that joined a Space another wallet
  provisioned -- can safely re-run it to heal a torn provisioning run.

## 0.27.2 - 2026-08-09

### Added

- `./edv` exports `EDV_SCHEME_VERSION`: the EDV-over-WAS scheme version (the
  version of the envelope wire format this package's cipher writes, per the WAS
  spec's Encryption Scheme Registry). It is the only place that number is
  declared; the codec's version gates and defaults now source it.

### Changed

- `ensureSpaceAndCollection` and the `initRecipients` descriptor seed stamp
  `version` (from `EDV_SCHEME_VERSION`) into the `encryption` descriptor they
  write, matching the `was.v` value the cipher binds into each envelope's
  AEAD-protected header -- one constant, two bindings, so the descriptor and the
  envelopes can never disagree. A collection already declared as a bare
  `{ scheme: 'edv' }` gains the explicit `version` on its next re-provision,
  which the spec defines as an idempotent no-op re-declaration (absent means
  `1`).

## 0.27.1 - 2026-08-06

### Changed

- Update dependencies; upgrade TypeScript to 6.x (pinned to `~6.0.3`), setting
  the now-required explicit `rootDir` in both tsconfigs.
- Encrypted-collection decrypt routing now lives in the EDV codec itself, for
  the handle and sync paths alike: an envelope whose JWE recipient `kid`s match
  none of the reader's candidate keys throws `UnknownEpochError` (moved to the
  errors module; still exported from `./edv`). The sync `DocCipher` no longer
  builds a separate single-key fallback codec, so envelopes encrypted directly
  to the key-agreement key are not readable on a collection with key epochs.
- `EncodedWrite` gained an optional `envelope` field: the already-parsed object
  form of `body` for consumers that need the object (`body` remains the wire
  truth). `EdvCodec` gained an optional `collectionId` constructor option to
  label decrypt-routing errors.
- The codec seam's read input is now the minimal structural `ResponseLike`
  (`data`/`json()`/`headers.get`) instead of `HttpResponse`, so a stored-body
  consumer needs no fake response object; `readJsonData`/`readEtag` accept it.

### Removed

- `EdvCodec`'s `hasEpochs` constructor option: the presence of `writeEpoch` now
  arms the decode-side `was.epoch` binding check (the two could only ever
  agree).
- `MasterState.deleted`: an absent or tombstoned resource surfaces as
  `WasSyncPort.get` resolving `null`, so the flag could never be `true`.
- The `OwnerKey` interface on `./edv`: its single `keyAgreementKey` field is
  inlined at the `addRecipient`/`replaceRecipient` signatures.

## 0.27.0 - 2026-08-05

### Added

- `signEpochs` option on `initRecipients` / `removeRecipient` /
  `replaceRecipient` (the epoch-configuration writers): a caller-supplied
  `EpochsSigner` that signs the epoch configuration being written, stamping the
  descriptor's new `epochsSig` member beside its `epochsMac`. Lets a consumer
  bind epoch acceptance to a root of trust the storage host cannot mint (the MAC
  alone cannot authenticate a configuration to a reader meeting an epoch for the
  first time, since its key is unwrapped from the served descriptor itself). An
  unsigned write to a changed configuration drops any stale `epochsSig` rather
  than carrying it forward.
- `epochsSigPayload` on the `./edv` subpath: the canonical, domain-separated
  payload bytes an `epochsSig` signs, so signer and verifier construct
  byte-identical input from the descriptor alone. `computeEpochsMac` and
  `wrapEpochSecret` are now exported from `./edv` as well.

## 0.26.0 - 2026-08-03

### Added

- `x25519RecipientFromDidKey` and `isEd25519DidKey` on the `./edv` subpath: the
  single rule for deriving a grantee's epoch-recipient key from the Ed25519
  `did:key` a capability request already names as its `controller`, producing a
  `RecipientPublicKey` ready for `initRecipients` / `addRecipient` /
  `replaceRecipient`. The recipient key therefore never travels on the wire --
  an explicit `{ id, publicKeyMultibase }` field would let a request pair
  controller DID A with recipient key B, and a granting client would have to
  verify the binding anyway, which for a `did:key` means performing this exact
  derivation. The derived id (`did:key:z6Mk...#z6LS...`) is byte-identical to
  what the grantee derives on its own side and resolves through the default
  `did:key` recipient resolver, so both axes of a share -- the pull zcap and the
  epoch roster entry -- point at the same entity. Previously each wallet carried
  its own copy of the Ed25519-to-Montgomery conversion.

## 0.25.0 - 2026-08-03

### Changed

- The EDV codec's update path (`encode` with a pre-read `current` envelope) now
  accepts the pre-existing resource id verbatim instead of asserting the EDV
  multibase id format. The assertion guards _creates_ against a human-readable
  id leaking onto the URL; on an update the id is already the server resource
  id, so rejecting it prevented no leak -- it only stranded documents authored
  by clients with their own id scheme (e.g. legacy uuid contact rows), making
  them uneditable through `DocCipher.encryptUpdate`. Creates keep the guard
  unchanged.
- `DocCipher.encryptUpdate` now surfaces the `epoch` id a multi-recipient update
  encrypted under (the descriptor's `currentEpoch`), matching `encrypt`, so an
  updater can re-stamp the write's key epoch.

## 0.24.0 - 2026-08-01

### Added

- `replaceRecipient` on the `./edv` subpath: replaces one reader (or several --
  `retire` takes a kid or an array) with another in ONE descriptor write, the
  shape of a key rotation cascading over a collection (e.g. a per-user key
  replaced by its successor). The incoming recipient is escrowed into every
  epoch, history included (`addRecipient`'s semantics), and the current epoch is
  rotated off the retiring recipient(s) (`removeRecipient`'s semantics), in a
  single compare-and-swap -- two requests total against the four a compose of
  the two halves would cost, and no intermediate state in which both keys are
  current. Idempotent to convergence like its halves: a naive re-run after a
  crash appends zero redundant epochs, and an escrow-only write leaves the
  `epochsMac` untouched (it binds the epoch configuration, not the recipient
  wraps). The pull-axis contract is `removeRecipient`'s verbatim (default zcap
  revocation, or a caller-supplied `pull` run only after the rotation is
  durable). The rotation ceiling is unchanged: nothing is re-encrypted, so a
  retired key still opens every pre-rotation epoch it was a recipient of.
- The `./edv` subpath exports `resolveEpochKeys` and its `ResolvedEpochKeys`
  type (previously internal to the cipher construction), so a consumer holding a
  bare `CollectionEncryption` descriptor can resolve the per-epoch read/write
  keys its own recipient entries unwrap.

## 0.23.0 - 2026-08-01

### Changed

- **BREAKING** (`./edv` subpath only): rename the `CollectionEncryption` value's
  noun from "marker" to "descriptor", following the spec wording ("encryption
  descriptor"). Renamed exports: `MarkerStore` to `EncryptionDescriptorStore`,
  `collectionMarkerStore` to `collectionDescriptorStore`, `resourceMarkerStore`
  to `resourceDescriptorStore`. The rename is full-depth: `read()` now resolves
  `{ descriptor, etag }` (previously `{ marker, etag }`), and the `replace()` /
  `create()` / `verifyEpochsMac()` parameters are named `descriptor`. Wire
  shapes and stored bytes are unchanged -- the word never appeared on the wire.
  The root `.` and `./sync` subpaths are unaffected.
- Update to `@interop/storage-core@0.3.12` (the descriptor wording in the
  `CollectionEncryption` type docs).

## 0.22.0 - 2026-08-01

### Added

- `initRecipients` accepts an optional pre-minted first `epoch`
  (`{ epochId, secret }`) to install instead of minting one, for a caller whose
  epoch key already exists -- e.g. a per-user key being enrolled into its
  wrap-set roster.
- The `./edv` subpath exports `unwrapEpochSecret` and `verifyEpochsMac`, so a
  consumer of a resource-hosted marker can unwrap its own recipient entry
  (rotation delivery) and authenticate the epoch configuration on a host that
  enforces no server-side marker invariants.

## 0.21.0 - 2026-07-31

### Added

- **Marker-store seam for the recipient primitives.** `initRecipients` /
  `addRecipient` / `removeRecipient` now mutate their `CollectionEncryption`
  marker through a `MarkerStore` port instead of being hard-wired to the
  Collection Description, so the same key-epoch machinery can manage a marker
  hosted anywhere a versioned JSON value can live (e.g. a per-user-key roster
  resource in a private collection). Two adapters ship on the `./edv` subpath:
  - `collectionMarkerStore({ collection })` -- the Collection Description's
    `encryption` member; the existing behavior, verbatim. Passing `collection`
    to the recipient operations works unchanged (it wraps in this adapter).
  - `resourceMarkerStore({ resource })` -- the marker stored verbatim as a plain
    JSON Resource. The resource starts absent, so the first `initRecipients`
    creates it with a guarded `If-None-Match: *` write (create-if-absent)
    instead of refusing a missing marker; subsequent recipient edits
    compare-and-swap against the resource's `ETag`. The server enforces its
    marker invariants (append-only epochs, monotone `currentEpoch`,
    non-decreasing `version`) only on Descriptions, so a resource-hosted marker
    relies on the client-side `epochsMac` plus epoch pinning, and should live in
    a plaintext collection.
- `removeRecipient` accepts a caller-supplied `pull` action in place of the
  default `space` + `revoke` zcap revocation, for markers whose pull axis lives
  elsewhere (e.g. a DID document naming the readers). The
  rotate-first/pull-second fusion is preserved: `pull` runs only after the
  rotation is durable, and should tolerate being re-run (`removeRecipient` is
  retried to convergence).
- `removeRecipient`'s `resolveRecipientKey` may now resolve `null` to signal
  drop-this-kid: the rotation then excludes that entry from the fresh epoch
  instead of throwing (the no-recipients-remaining guard stays intact).
- `Resource.getWithEtag()` reads a resource together with its `ETag` validator
  (the Resource counterpart of `Collection.describeWithEtag`), for
  lost-update-safe read-modify-write via `put(..., { ifMatch })`.

## 0.20.0 - 2026-07-22

### Added

- `ensureSpaceAndCollection` accepts an optional `collectionName` (the
  collection display name, defaulting to the collection id as before), so a
  wallet can provision collections with friendly names like "Verifiable
  Credentials" instead of `private-credentials`.

## 0.19.0 - 2026-07-22

### Added

- **New `@interop/was-client/sync` subpath: cross-replica synchronization
  support.** Everything a wallet needs to replicate one Space + Collection over
  WAS, gathered in one place:
  - `createWasSyncPort({ was, spaceId, collectionId })` builds a `WasSyncPort`
    over `was.request()` and the `Collection.changes()` feed. It moves stored
    bodies verbatim (no codec, no keys), rides the server's monotonic content
    `ETag` for conditional writes, stamps the `WAS-Key-Epoch` header, and
    returns the server-acked `version` from each write. `putMeta` is optional
    (present for a port that also syncs the user-writable `/meta` `custom`).
  - `contentCid(doc)` / `cidFrom({ doc })` derive a content-addressed id as
    `base64url(SHA-256(utf8(canonicalize(doc))))` (unpadded, JCS-canonicalized),
    and `deriveSpaceId(controllerDid)` derives a Space id the same way over the
    DID. Both are byte-identical across replicas -- a locked-fixture test pins
    the exact output. Hashing is synchronous and pure-JS (`@noble/hashes`), so
    the same bytes result in Node, the browser, and React Native.
  - `createPlaintextDocCipher({ collectionId })` is the identity `DocCipher` for
    a plaintext content-addressed collection, and `isEncryptedEnvelope(data)`
    tests whether a stored body is an EDV envelope. Both stay free of the
    `./edv` crypto graph.
  - `ensureSpaceAndCollection(...)` is idempotent Space + Collection
    provisioning (an `edv` or `plaintext` collection, optionally
    world-readable).
  - `SyncCheckpoint`, `WireDoc`, and one page of the feed reuse the shared
    `ChangesCheckpoint` / `ChangeDocument` / `ChangesPage` wire model from
    `@interop/storage-core`; `MasterState`, `WasSyncPort`, and `DocCipher` are
    the injectable seams a change engine depends on.
- **`WasSyncConflictError` / `WasSyncNotFoundError`** added to the typed error
  hierarchy (subtypes of `PreconditionFailedError` / `NotFoundError`): the 412
  conflict and 404 not-found signals a `WasSyncPort` raises so a push loop can
  catch exactly the conflict and re-read-and-reconcile.
- **`./edv` additions for encrypted-collection document ciphers.**
  `createEdvDocCipher(...)` builds a per-collection `DocCipher` that encrypts a
  document into its stored EDV envelope (content-derived or random resource id)
  and decrypts it back, supporting single-recipient, multi-recipient (key-epoch)
  collections, and unknown-epoch handling (`UnknownEpochError`).
  `ownerRecipient` builds the owner's `RecipientPublicKey` ("recipient zero")
  for `initRecipients`. The `DocCipher` interface and `isEncryptedEnvelope` are
  re-exported here for convenience.

## 0.18.0 - 2026-07-21

### Added

- **AEAD-authenticated `was` envelope binding on encrypted collections.** Every
  EDV envelope now carries a `was` parameter (scheme version, resource id, and
  key epoch where applicable) inside its JWE protected header, which is covered
  by the AEAD tag. On read, the codec verifies the decrypted binding against the
  requested resource id and the decrypting key's epoch, so a malicious server
  that swaps two resources' envelopes, serves a content-derived envelope under
  the wrong id, or replays one under a rolled-back epoch is detected as an
  `IntegrityError`. The resource metadata (`.../meta`) envelope is bound the
  same way. Envelopes written before this change (no `was` parameter) still read
  unchanged.
- **Authenticated epoch configuration (`epochsMac`).** The Collection
  `encryption` marker now carries a MAC over its epoch configuration (scheme,
  version, `currentEpoch`, and the ordered epoch id list), keyed via HKDF from
  the current epoch's secret -- which the server never holds. `initRecipients`
  and the rotation inside `removeRecipient` write it; `addRecipient` preserves
  it. A reader that holds the current epoch verifies it before writing, so a
  server-side rollback of `currentEpoch` or a fabricated epoch list fails to
  authenticate (`IntegrityError`). Markers without the MAC are accepted for
  back-compat.
- **Scheme versioning.** The `encryption` marker's optional `version` is stamped
  as `1` when the client first declares key epochs, and bound into each
  envelope's `was.v`. A marker or envelope declaring a version this client does
  not implement is refused with a typed `EncryptionError` rather than
  mis-handled.

## 0.17.0 - 2026-07-20

### Changed

- `Space.collections()` and `WasClient.listSpaces()` now transparently follow
  the server's `next` pagination links, buffering every page into a single
  listing (as `Collection.list()` already does). `listSpaces()` recomputes
  `totalItems` from the collected items, since a paginating server omits it on
  truncated pages.
- Bumped `@interop/storage-core` to `^0.3.7`, whose `CollectionsList` and
  `SpaceListing` now carry the `next` continuation link (and `SpaceListing`'s
  `totalItems` is now optional, present only on a complete unpaginated listing).

### Added

- `Space.collectionsPages()` streams the collections listing one page at a time,
  following `next` on demand -- for large spaces, or to stop early.

### Fixed

- **Conditional-codec creates fail closed on backends without
  `conditional-writes`.** An encrypted `put(id, ...)` whose pre-read returned
  nothing (which cannot distinguish "absent" from "exists but unreadable" -- WAS
  masks unauthorized reads as 404) used to send a fresh insert guarded only by
  `If-None-Match: *`; a backend that ignores that header would silently
  overwrite the existing envelope and reset its EDV sequence. The write path now
  probes the backend's advertised features and refuses the ambiguous insert with
  a clear `ValidationError` instead. Creates via `add()` (freshly minted ids)
  and readable-document updates are unaffected.
- `storeChunk` / `getChunk` are now gated on the backend advertising the
  `chunked-streams` affordance, throwing `NotSupportedError` when it is absent
  (mirroring `find`'s `blinded-index-query` gate) -- previously a server with no
  `/chunks/{n}` route produced misleading "parent document does not exist" /
  "chunk not found" errors.
- A read candidate key that fails to unwrap its own epoch entry
  (`KeyUnwrapError` from a lazy epoch key with a corrupt recipient entry) is now
  treated as a key miss -- the decrypt loop tries the next candidate -- instead
  of being misreported as ciphertext tampering (`IntegrityError`).
- The default single-document encrypted blob cap is now 512 KiB (was 5 MiB),
  sized so the encrypted envelope (~1.78x inflation for binary) stays under the
  ~1 MiB JSON body limit typical servers apply to the single-document path -- an
  oversized write now gets the codec's clear guidance toward the chunked path
  instead of an opaque server-side 413. Pass `maxBlobBytes` to raise it against
  a server with a larger limit.
- A lazy epoch key no longer caches a failed unwrap for the life of the handle:
  a transient failure is retried on the next read.
- `unwrapEpochSecret` now honors its "returns null for a corrupt entry" contract
  for malformed (non-base64url) `encrypted_key` / `epk.x` values, which
  previously escaped as raw decode errors past the callers' typed-error guards.
- Retrying `removeRecipient` after a transient revoke failure no longer appends
  a redundant rotated epoch per attempt: a retry that finds the departing reader
  already excluded from the current epoch skips straight to the revoke step.
- `collectPages` appends items without spreading them as call arguments, so a
  very large single page cannot hit the engine's max-arguments ceiling.

### Changed

- Backend-feature detection is now a single shared probe
  (`internal/features.ts`) consulted by both EDV write paths (`WasTransport` and
  the codec-seam write orchestration), with the same definitive-vs-transient
  caching rules in both.
- The reserved-path-segment guard now also runs inside the URL builders'
  collection/resource id slots, so every URL-forming entry point is covered
  uniformly (handle constructors still guard for the earlier failure).
- The masked-404 "fail closed on an unreadable description" policy is now stated
  once (`unreadableDescriptionError`) and shared by `Space.configure` /
  `Collection.configure` / codec resolution / recipient management; the error
  classes are unchanged, message wording is unified.
- `describeCollection` and `Collection.describeWithEtag` now share one request
  shape; the HTTP-status-to-named-error mapping in `WasTransport` is funneled
  through one helper; the `urn:zcap:root:` id grammar, the module `TextEncoder`,
  and the CodecHolder wiring are each declared once.
- New exported `CollectionWritableFields` type names the writable Collection
  Description fields used by `configure` / `replaceDescription`.
- `addRecipient` wraps its per-epoch keys concurrently (matching
  `initRecipients` / `removeRecipient`); `didKeyResolver` memoizes per key id;
  the JWE recipient descriptor is computed once per codec instead of per write.
- The encrypted codec now consumes upstream primitives instead of its own local
  approximations: a key-miss on read (wrong or rotated key, so the decrypt loop
  should try the next candidate) is discriminated from a ciphertext-integrity
  failure via the cipher's typed `KeyMissError` (matched by error name, so a
  duplicated cipher install does not defeat it) rather than by matching literal
  error message strings; and an explicit `put(id, ...)` id is validated with the
  EDV client's `assertDocId` (a full multibase decode plus multihash length
  check) rather than a local base58 charset regex, so a non-EDV id is rejected
  before it can leak onto the URL.

## 0.15.0 - 2026-07-19

### Added

- **Chunked encrypted blobs over WAS (transport half).**
  `WasTransport.storeChunk` / `getChunk` -- which previously threw
  `NotSupportedError` -- now bind the server's `/{resourceId}/chunks/{index}`
  chunk addressing (the `chunked-streams` backend feature): `storeChunk`
  serializes the EDV chunk object and `PUT`s it to the chunk's own URL as
  `application/octet-stream` (so the server's streaming binary path, not its
  bounded JSON parser, carries it), and `getChunk` fetches and parses it back,
  mapping an absent chunk or parent to the `NotFoundError` that `EdvClientCore`
  dispatches on. With these in place, `EdvClientCore.insert({stream})` /
  `getStream` drive chunked encrypted blobs over a WAS server end-to-end -- a
  blob larger than the single-document cap round-trips byte-for-byte (live
  integration coverage).
- New `resourceChunkPath` / `chunksContainerPath` builders in the internal path
  module.

### Changed

- The oversized-blob rejection in the EDV codec now points callers at the
  working chunked stream path (`EdvClientCore.insert({stream})` / `getStream`)
  instead of describing chunking as unavailable, and its `maxBlobBytes` JSDoc
  now states the actual 5 MiB default (the code is unchanged).

## 0.14.5 - 2026-07-12

### Added

- Export `writeHeaders` (with its `WritePrecondition` options type) from the
  root entry point, completing the conditional-write helper pair with the
  already-exported `readEtag`.

## 0.14.4 - 2026-07-11

### Added

- Export `parseSpaceTarget` (with its `ParsedSpacePath` result type) and
  `readEtag` from the root entry point, so consumers can reuse the server-URL
  target parsing and ETag reading instead of keeping parallel copies.

## 0.14.3 - 2026-07-11

### Changed

- Remove storage-core temporary type shims.

## 0.14.2 - 2026-07-11

### Changed

- Bump to latest `@interop/minimal-cipher` and `@interop/edv-client` deps.

## 0.14.1 - 2026-07-11

### Added

- **Multi-recipient encrypted Collections and key epochs.** An encrypted
  Collection can now give several apps read access, each holding its own X25519
  key-agreement key, and removing one of them means something cryptographically
  -- not only at the authorization layer. On the `@interop/was-client/edv`
  subpath:
  - `initRecipients({ collection, recipients })` mints the first key epoch and
    wraps its collection key to each initial reader.
  - `addRecipient({ collection, recipient, owner })` wraps every epoch's key to
    a new reader -- escrow semantics, so "add a reader" means it can read the
    Collection, history included. No rotation: adds are inexpensive.
  - `removeRecipient({ collection, space, recipientId, revoke })` is the full
    removal: it rotates the epoch, minting a fresh key wrapped only to the
    remaining readers (the read axis -- prospective), and once the rotation is
    durable revokes the reader's zcap(s) (the pull axis -- immediate,
    server-enforced). Already-revoked capabilities are tolerated, so the
    operation is safely retryable if a concurrent description update interrupts
    it. Resources written after the removal are unreadable to the removed reader
    even if it gets the ciphertext.

  The same `createEdvEncryption` provider transparently encrypts each write
  under the current epoch and decrypts any epoch a reader still holds, so
  `collection.put` / `get` are unchanged. Each write stamps the epoch it used
  (the `WAS-Key-Epoch` header), surfaced on `meta()`, listings, and the
  `changes` feed. Recipient edits use a compare-and-swap (`If-Match`) on the
  Collection Description and retry on a concurrent change, so two racing adds
  cannot clobber one another. A read that unwraps no epoch key throws the new
  `KeyUnwrapError` (a subtype of `EncryptionError`), never plaintext.

  Important: Rotation protects post-rotation writes only. It never claws back
  data a reader already downloaded, and a removed reader keeps every earlier
  epoch's key, so a pre-rotation resource whose ciphertext it gets stays
  readable to it. The pull axis (the zcap) and the read axis (the epoch key) are
  kept separate everywhere; neither alone removes a reader.

- **`Collection.describeWithEtag()` / `Collection.replaceDescription()`** --
  read the Collection Description with its `ETag`, and write it back with an
  optional `If-Match` compare-and-swap (`PreconditionFailedError` on a stale
  validator). The generic description-CAS primitive the recipient operations
  build on.

- New exports: `KeyUnwrapError` and `IntegrityError`; the
  `CollectionEncryptionEpoch` / `CollectionEncryptionRecipient` marker types;
  and, from the `edv` subpath, `initRecipients` / `addRecipient` /
  `removeRecipient`, `mintEpoch` / `epochKeyIdFor`, and the `OwnerKey` /
  `RecipientPublicKey` types.

- **`IntegrityError`** (a subtype of `EncryptionError`): reading a tampered or
  corrupted encrypted resource with a valid key now throws it, instead of
  misreporting the failure as a recipient-membership problem (`KeyUnwrapError`).

- `Space.configure()` now fails closed, like `Collection.configure()` already
  did: when the current description cannot be read (missing or unauthorized), it
  throws a `ValidationError` unless a full description or the new `force: true`
  option is supplied -- instead of silently defaulting the controller to the
  caller and dropping the existing name.

### Changed

- Recipient edits made through `Collection.replaceDescription()` (including
  `initRecipients` / `addRecipient` / `removeRecipient`) now take effect on the
  same Collection handle immediately: the handle re-resolves its codec after an
  encryption change instead of reusing the one from before the rotation.

- Historical epoch keys are unwrapped lazily on the first decrypt that names
  them (and cached); writes only unwrap the current epoch. The write-key
  fallback also selects the current epoch by id instead of relying on array
  order.

- `mintEpoch` no longer returns a `keyPair` property (both in-repo callers only
  used `epochId` / `secret`).

- Removed the unused `metadataMode` property from the `ResourceCodec` interface
  and both codecs; the metadata transform is fully owned by `encodeMeta` /
  `decodeMeta`.

- The X25519 multibase framing, raw-secret handling, and did:key resolution in
  the `edv` subpath now come from `@interop/x25519-key-agreement-key` (>= 5.2.0)
  instead of local implementations.

### Fixed

- `removeRecipient` now derives the surviving reader set from the current epoch
  only. Previously it unioned recipients across all epochs, so a reader removed
  in an earlier rotation was silently re-added (re-escrowed) by a later removal.

- An epoch-bearing `encryption` override passed to
  `space.collection(name, { encryption })` now resolves the epoch codec.
  Previously the epoch marker was dropped and the single-key path taken,
  breaking reads (spurious `KeyUnwrapError`) and writes (undecryptable by
  marker-based readers) -- including the override `Space.createCollection`
  pre-seeds.

- A transient failure probing the server's backend features no longer
  permanently degrades `WasTransport` for its lifetime (non-atomic inserts,
  `find()` throwing `NotSupportedError`). Definitive absence (404/405/501) is
  still cached as "no features"; transient errors now surface to the caller and
  the next call re-probes.

- `WasClient.fromCapability()` now resolves capability targets on servers
  mounted under a base path (e.g. `https://host/was/`), matching `revoke` and
  `grant`.

- Malformed percent-escapes in a space path (e.g. `%ff`) are treated as an
  invalid path and reported through the usual typed errors instead of crashing
  with a raw `URIError`.

- `Resource.meta()` throws a typed `WasServerError` on an empty or non-JSON 200
  response instead of crashing with a `TypeError`.

- Ids parsed from a `Location` response header no longer retain a query string
  or fragment.

- `AddResult.contentType` is populated on POST adds even when the server omits
  `content-type` from the 201 response body.

## 0.14.0 - 2026-07-10

### Added

- **Blinded-index content query (EDV `find` over WAS).** `WasTransport.find()`
  now binds the EDV-over-WAS profile to the server's `blinded-index` query
  profile (`POST .../query`, the `blinded-index-query` backend feature) instead
  of throwing. `EdvClientCore.find({ equals | has, count, limit })` therefore
  works against a WAS server: the client blinds the query with its HMAC key, the
  server matches it against the blinded `indexed` entries of stored documents by
  opaque string comparison (it does no crypto and never sees an attribute name
  or value in plaintext), and the matching encrypted envelopes come back and are
  decrypted client-side. Count queries return a bare `{ count }`.

  Pagination is native: `EdvClientCore.find` accepts a `cursor` option and
  surfaces the server's opaque `cursor` on its result alongside `hasMore: true`,
  so pages past the first are walked entirely through the client -- pass the
  previous page's `cursor` back in and read the next one off the (decrypted)
  result -- without reaching for the transport directly. This requires
  `@interop/edv-client` >= 17.6.0 and `@interop/data-integrity-core`

  > = 8.2.0. The profile has no ids-only mode, so an explicit
  > `returnDocuments: false` is dropped (like `returnDocuments: true`) and full
  > documents are returned -- the core's documented best-effort degradation for
  > that option.

  `find()` gates on the backend affordance: it throws `NotSupportedError` when
  the Collection's backend does not advertise `blinded-index-query` (without
  issuing the query), and maps a 404 from the query endpoint to `NotFoundError`.

  The server side also enforces the EDV unique-attribute invariant on writes: an
  insert (or update) claiming a `unique: true` blinded attribute already held by
  another live document in the Collection is rejected with a 409, which the
  client surfaces as `DuplicateError`. On `update`, a stale-write 412 (the
  stored document changed since it was read) surfaces as `InvalidStateError`,
  the recoverable re-fetch-and-retry case. (Note the codec-based encrypted
  collections -- `createEdvEncryption` -- construct their cipher without an HMAC
  and blind nothing at write time, so nothing they store is findable by this
  query yet; content search for that path is a separate follow-up.)

- **Capability revocation.** `space.revoke(zcap)` submits a delegated capability
  to its Space's revocation endpoint
  (`POST /space/:spaceId/zcaps/revocations/:capabilityId`); from then on the
  capability is rejected wherever a Space-rooted chain is verified -- writes,
  privileged routes, and the capability leg of reads. Previously the only lever
  against a leaked capability was a short `expires` and waiting it out.
  `was.revoke(zcap)` is the same operation with the Space derived from the
  capability's `invocationTarget`.

  Both parties the server authorizes can call it: the Space controller, and any
  controller in the capability's own delegation chain (so an application can
  revoke the capability it holds, without being granted anything extra). The
  client invokes the revocation URL's own root capability, whose synthesized
  controller covers both, so there is no shape to choose and no extra
  round-trip.

  Revocation is scoped to one Space -- there is no cross-Space or global
  revocation -- and it withdraws only what the _capability_ granted: because
  access-control policies are permissive, a `PublicCanRead` target stays
  publicly readable afterwards. It is also prospective: a revoked reader of an
  encrypted Collection still holds the keys for ciphertext it already fetched.

  `revoke()` is deliberately **not** idempotent. Revoking an already-revoked
  capability throws `ValidationError` (the server's 400), which it reports with
  the same problem type it uses for a tampered, expired, or foreign-rooted
  capability -- indistinguishable to the client, so none of them are swallowed.

### Changed

- **`WasTransport.updateIndex()` now says why it throws.** It still throws
  `NotSupportedError`, but the message (and JSDoc) now explain that this is by
  design, not a missing server affordance: in the EDV-over-WAS profile, index
  entries are not a separate server-side resource -- the `indexed` array rides
  inside the stored document envelope, so an ordinary `update()` of the full
  document is the re-index operation. Chunked streams (`storeChunk` /
  `getChunk`) remain unsupported, still pending the server's `chunked-streams`
  affordance.

- **A grant into the Space tree now roots its chain at the Space.** When no
  parent capability is given, `collection.grant(...)` (and a `was.grant(...)`
  whose `target` lies under the server's `/space` tree) delegates from the
  **Space's** root capability, carrying the narrower target as an attenuated
  `invocationTarget`, instead of delegating from the target's own root
  capability. Both forms grant exactly the same access, but only a Space-rooted
  chain can be revoked, so capabilities minted by the previous shape -- the
  leaked-session-key case revocation exists for -- could not be revoked at all.
  A grant that re-delegates a held capability, or whose target lies outside the
  Space tree (e.g. `/kms`, or another origin), is unaffected.

## 0.13.3 - 2026-07-09

### Added

- `collection.changes({ checkpoint, limit })` -- reads one page of a
  Collection's replication change feed (the `changes` query profile), returning
  `{ documents, checkpoint }`. Each `ChangeDocument` carries `id`, `_deleted`,
  `updatedAt`, `version`, and the optional `metaVersion` / `createdBy` / `data`
  / `custom`, so a replica learns each Resource's creator from the feed rather
  than fetching `/meta` per Resource; a tombstone keeps its `createdBy`.

  Deliberately a single page rather than an iterator: it is shaped for an RxDB
  `pull.handler(checkpoint, batchSize)`, which owns the iteration and persists
  the checkpoint between batches. Resume by passing the returned `checkpoint`
  back; a page shorter than `limit` means the caller has caught up.

  Requires the Collection's backend to advertise the `changes-query` feature (a
  backend without it answers `501`). On an encrypted Collection the documents'
  `data` / `custom` are the scheme's opaque envelopes -- `changes()` does not
  decrypt them, unlike `get()`.

  The `ChangeDocument` / `ChangesPage` / `ChangesCheckpoint` wire shapes are
  `@interop/storage-core` exports; import them from there.

## 0.13.2 - 2026-07-09

### Changed

- Update to latest `storage-core` (adds `createdBy` field).

## 0.13.1 - 2026-07-04

### Changed

- Update to latest `edv-client` and `minimal-cipher` (with AES-KW pure JS
  fallback).

## 0.13.0 - 2026-07-04

### Added

- **`space.exportStream()` and `space.exportBlob()`.** Two additive companions
  to `export()` for large-space and container use cases:
  - `exportStream()` returns the export response's `ReadableStream<Uint8Array>`
    -- the constant-memory path, for piping the tar archive to a file, a
    `CompressionStream`, or another request without buffering the whole space
    into RAM. The stream must be consumed or cancelled.
  - `exportBlob()` returns a `Blob` typed `application/x-tar` (normalizing the
    type when the server omits or mislabels it), pairing directly with
    `import(tar)` so a space copy is `spaceB.import(await spaceA.exportBlob())`.
    Note: in Node a Blob is memory-backed, so it does not lower peak memory
    versus `export()`; it is a typed-container convenience.

  All three variants share one request helper that fails with a typed
  `WasServerError` -- rather than a raw "body stream already read" `TypeError`
  -- if a non-conformant server mislabels the archive as JSON (which makes the
  transport pre-consume the body).

### Fixed

- **Wrong-target request safety.** Id validation now lives at the layer that
  owns the path grammar, closing several silent path-collision holes:
  - The `Collection` constructor rejects reserved ids (mirroring `Resource`), so
    `space.collection('policy').delete()` can no longer silently DELETE the
    space's access-control policy (same for `backends` / `quotas` / `linkset` /
    `export` / `import` / `query`). The redundant guard inside `configure()` was
    removed; `createCollection()` keeps its pre-flight guard.
  - `collection.get(id)` delegates to the resource handle, so the reserved-id
    guard applies to reads, not just writes.
  - The path builders reject empty and dot-segment ids (`''` / `.` / `..`),
    which WHATWG URL resolution would collapse into a different endpoint
    (`resource('.').delete()` used to target the collection listing).
  - `fromCapability()` classifies the invocation target with a real path parser
    (`parseSpacePath`) instead of destructuring the first three segments: a
    sub-resource target (`/space/s/policy`, `/space/s/c/r/meta`, ...) now throws
    a clear `ValidationError` instead of silently returning a handle whose
    derived URLs mismatch the capability.
- **`getText()` / `getBytes()` no longer throw on JSON-typed resources.** The
  request layer pre-consumes JSON bodies, so the raw escape hatches re-serialize
  the parsed value instead of crashing on the consumed stream (documented
  caveat: not byte-identical for JSON, since insignificant whitespace is not
  preserved).
- **UTF-8 BOM survives the encrypted text round-trip.** The EDV codec's decoder
  no longer strips a leading BOM (`ignoreBOM: true`), so BOM-prefixed text/\*
  bytes round-trip byte-exact.
- **`configure()` fails closed when the current description is unreadable.**
  When `describe()` is masked (404) and neither `backend` nor `encryption` is
  supplied, `configure()` throws instead of sending a merge body that would
  silently drop an existing collection's backend or trip `encryption-immutable`.
  Pass `force: true` (new option) to create a new collection through a handle.
- **Conditional writes against an unreadable existing document get a clear
  error.** With a PUT-only capability on an existing encrypted document, the 412
  from the fresh-insert precondition is re-thrown naming the real cause
  (document exists but is unreadable), instead of an inexplicable failed create.
- **`setName()` / `setTags()` are lost-update-safe.** Both now pin their
  full-replacement metadata write to the `meta()` read's ETag (`If-Match`), so a
  concurrent metadata write surfaces as `PreconditionFailedError` instead of
  being silently erased.
- **`put()`/`add()` honor an explicit content type for JSON data** (e.g.
  `application/ld+json`) on plaintext collections, matching the encrypted path,
  instead of silently storing `application/json`.
- `mapError()` tolerates malformed `problem+json` `errors` entries (`null` /
  primitives) instead of masking the real error with a `TypeError`.
- `collection.add()` resolves a relative `Location` header against the request
  URL, so `AddResult.url` is always absolute.
- The pagination cycle guard canonicalizes the first page URL, so a next-link
  back to page 1 cannot yield duplicate items when the caller-supplied URL was
  not in canonical form.
- The EDV codec validates the prior envelope's `sequence` on update, so a
  foreign envelope without one fails as a typed `EncryptionError` instead of a
  raw `Error` from the cipher.
- `dataOrNull` maps an undefined response body (non-JSON content-type or 204) to
  `null` instead of casting `undefined` through as the read result.

### Changed

- **`WasTransport.insert()` no longer doubles round trips.** When the
  collection's backend advertises `conditional-writes`, an insert is a single
  atomic `PUT` with `If-None-Match: *` (412 maps to `DuplicateError`); otherwise
  the existence pre-check uses a bodiless `HEAD` instead of downloading the
  stored envelope.
- Base64 encoding of encrypted binary writes is chunked (no more per-byte string
  concatenation on multi-MiB blobs).
- Internal dedup: shared `readData` / `delegateGrantAt` / `buildPageWalk` /
  `resolvePayload` / `envelopeBytes` helpers; the conditional-write
  orchestration moved into `internal/write.ts` (`upsertResource`); the
  `Resource` codec plumbing collapsed to a single resolver; `resolveCodec` reads
  the marker itself. Removed the unused `spaceLocation()` builder.

## 0.12.0 - 2026-07-01

### Added

- **Content-derived EDV document ids**
  (`createEdvEncryption({ idDerivation: 'content' })`). In `'content'` mode,
  `add()` on an encrypted collection encrypts first, derives the document id
  from the envelope's JWE ciphertext (`EdvDocumentCipher.deriveId` from
  `@interop/edv-client` 17.4.0 -- a truncated SHA-256 in the standard 128-bit
  multibase id format), stamps it on the envelope, and writes under that id --
  making documents content-addressed: the id is byte-stable across replicas with
  no mapping table, and hashing only the ciphertext leaks nothing about the
  plaintext (and survives adding a recipient). The trade-off is immutability --
  an "update" is delete-old + add-new -- so `'content'` suits write-once /
  append-only collections (e.g. a replicating credential store). The default
  stays `'random'` (the classic mutable-document `generateId()` model), and the
  explicit-id `put(id, ...)` path is unchanged in both modes.

### Changed

- Bumped `@interop/edv-client` to `^17.4.0` (adds `EdvDocumentCipher.deriveId`).

## 0.11.0 - 2026-07-01

### Changed

- **Encrypted resource metadata (`name` / `tags`).** On an encrypted collection,
  a resource's user-writable metadata (`custom`) is now encrypted into an EDV
  Document envelope by the codec before it is sent, symmetric with how content
  is stored -- so `setName` / `setTags` / `setMeta` **no longer throw** on an
  encrypted collection (the previous behavior) but instead round-trip
  transparently: `meta()` decrypts `custom` back to plaintext `{ name, tags }`
  for a keyed reader, while the server only ever sees an opaque envelope. The
  codec seam's `allowsServerMetadata: boolean` is replaced by
  `metadataMode: 'plaintext' | 'encrypted'`, with new `encodeMeta` /
  `decodeMeta` transforms (identity for the plaintext codec, encrypt/decrypt for
  `EdvCodec`).
- **`resource.setMeta()` returns the `/meta` ETag and accepts conditional
  options.** It now returns `{ etag }` (the metadata's own `metaVersion`,
  independent of the content ETag) and accepts `{ ifMatch, ifNoneMatch }` for a
  lost-update-safe metadata write (412 on a stale precondition). `meta().etag`
  is now this `/meta` validator (absent until a metadata write), not the content
  version -- use the content write/read ETag for conditional content writes.
- **EDV content is stored as `application/json`.** No client change was needed
  (the codec already defaulted to `application/json`); this note records that
  the server's `edv` scheme profile was corrected to match what the codec stores
  (an EDV Encrypted Document, `{ jwe, ... }`), so the codec's content writes now
  pass a marker-enforcing server end-to-end.

## 0.10.0 - 2026-07-01

### Changed

- **BREAKING**: Encrypted resources now carry their content type and encoding in
  the EDV document `meta`, with the payload inline in `content`. A decrypted EDV
  document is `{ content, meta }`: `meta.contentType` holds the plaintext MIME
  type and `meta.encoding` is the payload discriminator -- absent for JSON
  (`content` is the value verbatim), `"utf-8"` for text (`content.text` is a
  legible UTF-8 string, no base64 inflation), `"base64"` for binary
  (`content.bytes`). This replaces the in-band `@interop/was-client:edvBlob`
  marker record, which lived in the caller's `content` namespace. The change (1)
  closes a caller-data collision -- a JSON object shaped like `{ bytes: '…' }` /
  `{ text: '…' }` now round-trips as itself rather than being reconstructed as a
  `Blob`; (2) makes encrypted resources readable by any profile-conformant
  client (the format is a documented profile, not a private key); and (3) adds
  first-class encrypted **text** (HTML / plain-text / CSS / SVG / XML) stored
  legibly without the ~33% base64 inflation. Text and binary both read back as a
  `Blob` typed `meta.contentType`, matching the plaintext `get()` contract.
  Breaking: binary previously written with the old marker will not decode under
  the new reader (a clean cut -- the EDV inner-document profile was still being
  drafted). The single-document inline cap is raised from 1 MiB to 5 MiB.
- **`collection.add()` reports the plaintext content type of an encrypted
  resource.** `add(png, { contentType: 'image/png' })` now returns
  `AddResult.contentType: 'image/png'` (from the resolved `meta.contentType`)
  instead of the opaque envelope type `application/json`.
- **`EdvCodec` now uses edv-client's public `documentCipher` surface.** It
  encrypts/decrypts through `EdvClientCore.documentCipher`
  (`createDefaultRecipients` / `encrypt` / `decrypt`, the new public
  `EdvDocumentCipher` added in `@interop/edv-client@17.3.0`) instead of the
  private `_createDefaultRecipients` / `_encrypt` / `_decrypt` methods. The
  codec seam is unchanged (the WAS `Collection`/`Resource` remains the
  transport); no public API or behavior change.
- **The preferred EDV envelope content type is now `application/jose+json`**
  (the JWE JSON Serialization media type, RFC 7516), replacing the previous
  `application/edv+json`. This aligns with the WAS spec's Encryption Scheme
  Registry, which maps the `edv` scheme to `application/jose+json`. The exported
  constant is renamed `EDV_CONTENT_TYPE` to `JOSE_CONTENT_TYPE` (breaking) and
  now holds the new value; the zero-server-change `application/json` default is
  unchanged.
- **`put` / `add` no longer type-accept a top-level JSON primitive.** Their
  `data` parameter was typed `Json | Blob | Uint8Array`, so
  `collection.put('greeting', 'hello')` / `add(42)` / `add(null)` type-checked
  but threw a `ValidationError` at runtime (on both the plaintext and EDV paths
  -- the wire and EDV-content encoders only carry container JSON). The parameter
  is narrowed to the new exported `ResourceData` type
  (`JsonObject | JsonArray | Blob | Uint8Array`), so a bare primitive is now a
  compile-time error; wrap it in an object or array to store it.

### Fixed

- **Reserved-id rejection is now split by kind to match the reference server.**
  The client guarded both collections and resources against one flat union of
  reserved segments, so it over-rejected ids the server accepts
  (`resource('export')`, `resource('collections')`,
  `createCollection({ id: 'backend' })`) and omitted the server's non-spec
  `import` endpoint, letting `createCollection({ id: 'import' })` pass the
  client guard only to 409 at the server. `assertNotReserved` now selects
  `RESERVED_COLLECTION_IDS` or `RESERVED_RESOURCE_IDS` by kind, mirroring the
  server's per-kind sets.
- **A non-envelope document in an encrypted collection now throws a typed
  `EncryptionError`.** `EdvCodec.decode` passed whatever JSON it read straight
  to the cipher, and the conditional-write update path did the same with the
  pre-read prior document; a plaintext or foreign resource (one with no `jwe`
  field) made the EDV core throw a raw `TypeError` instead of a `WasError`. Both
  paths now validate the EDV envelope shape and surface an `EncryptionError`.
- **Fail-closed encryption: an unreadable collection marker no longer downgrades
  to plaintext.** When an encryption-capable client held a resource-scoped
  capability, the marker-discovery GET on the collection description was
  unauthorized; WAS masks that as a 404, which `resolveCodec` conflated with "no
  marker" and handed back the identity codec -- writing the caller's secret as
  server-visible plaintext into an encrypted collection. An unreadable
  description is now treated as ambiguous and fails closed (throws
  `EncryptionError`); pass an explicit per-handle `encryption` override
  (`'plaintext'`, or a scheme/keys override) to proceed deliberately.
- **Reserved resource ids are rejected on every operation, not just `put`.**
  `resourcePath(s, c, 'policy')` is byte-identical to the collection policy
  path, so `collection.resource('policy').delete()` silently wiped the
  collection's access-control policy (same collision for `backend` / `quota` /
  `linkset`). The reserved-id guard now runs at `Resource` construction,
  covering read / delete / meta / policy / put uniformly.
- **`configure()` now invalidates the memoized codec when it enables
  encryption.** A read caches the identity (plaintext) codec while a collection
  is still plaintext; `configure({ encryption: { scheme: 'edv' } })` flipped the
  collection encrypted server-side but left the cached codec in place, so a
  subsequent `put` wrote server-visible plaintext into the now-encrypted
  collection. `configure()` now drops the cached codec whenever it sets the
  `encryption` marker, and child resource handles obtained via
  `collection.resource(id)` delegate to the parent's codec on every call so the
  invalidation propagates to them too.
- **A stored top-level JSON `null` no longer crashes reads.**
  `@interop/http-client` pre-consumes the body into `.data` for JSON
  content-types, so a stored `null` arrived as `.data === null`;
  `readJsonData`'s `response.data ?? response.json()` treated that as "absent"
  and re-invoked `.json()` on the already-consumed stream, throwing
  `Body has already been used`. The check now tests for `undefined`, so `get()`
  / `publicRead()` return `null` as stored.
- **A transient marker-discovery failure no longer permanently poisons a
  handle.** `Collection`/`Resource` memoized the in-flight codec _promise_ with
  `??=`, so a transient 500 / network error during marker discovery cached a
  rejected promise and every later `get` / `put` / `add` on that handle re-threw
  the stale error with no retry, even after the server recovered. The memo is
  now cleared on rejection (guarded against clobbering a newer in-flight
  promise), so the next call retries; a successful resolution is still memoized
  once per handle.
- **`list()` / `publicListCollection()` no longer silently return only the first
  page.** A collection larger than the server's page size yielded a listing with
  `items.length < totalItems` and no error, because neither method followed the
  response's `next` continuation link. Both now transparently follow `next` from
  page to page (each dereferenced with the same authorization), aggregating
  every page into a single listing; the returned envelope omits `next`, since
  the whole list has been collected. A self-referential or already-seen `next`
  ends the traversal defensively rather than looping forever.
- **`Collection.configure()` no longer drops `backend` / `encryption`.** It
  carried only `name` forward from the fetched description, so on a
  replace-semantics server `configure({ name })` dropped an EDV collection's
  `backend` or cleared its `encryption` marker (tripping
  `encryption-immutable`), and the returned `CollectionDescription` reported
  `encryption === undefined` unconditionally. It now merges every current field
  forward (mirroring `Space.configure`), so omitted fields are preserved in both
  the PUT body and the returned description.
- **`mapError` no longer throws a `TypeError` on a non-array `errors` field.** A
  non-conformant `application/problem+json` body with `errors` as a non-array
  (e.g. `{ "errors": "boom" }`) passed the optional-chaining guard but threw
  inside `.map`, replacing the intended `WasError` subclass with an opaque
  `TypeError`. The `errors` field is now guarded with `Array.isArray` before
  mapping its details.
- **`collection.resource(id, { encryption })` now honors the per-resource
  override.** `HandleOptions.encryption` was advertised on the `resource()`
  factory but silently dropped: the method forwarded only `capability` and
  always pinned the resource to the parent collection's shared codec, so a
  per-resource override had no effect. When an override is passed, the resource
  now resolves its own codec from it (winning over the Collection's marker and
  skipping marker discovery, per `EncryptionOverride`); without one, the
  resource still shares the collection's codec to avoid a redundant
  marker-discovery round-trip.
- **`toUrl` no longer drops a base-path prefix on `serverUrl`.** A leading-slash
  path resolved with `new URL('/space/x', 'https://host/was/')` is
  origin-absolute, silently dropping the `/was` prefix, so every signed request
  and derived zcap `invocationTarget` targeted the wrong path and 404'd for any
  WAS deployment mounted under a sub-path. The path is now joined onto the
  server's base path (a trailing slash is ensured and the path made relative),
  so a sub-path mount is preserved; a bare-origin `serverUrl` is unaffected.
- **`fromCapability` now validates `invocationTarget` and round-trips encoded
  ids.** A missing / relative / malformed target threw a raw `TypeError` from
  `new URL(...)`; it now throws a typed `ValidationError` (carrying the original
  error as `cause`). Each path segment is also `decodeURIComponent`'d before the
  path builders re-encode it, so an id containing non-unreserved characters is
  no longer double-encoded.
- **Create responses no longer assume a JSON body with `id`.** `createSpace` /
  `createCollection` / `add` read `data.id` directly, so a body-less 2xx that
  returned the id only in the `Location` header threw a `TypeError`. A shared
  `createdId` helper now prefers the body `id`, falls back to the last (decoded)
  segment of the `Location` header, and throws a typed `WasServerError` when the
  response carries neither.
- **`publicRead` / public listing now return `null` on 401/403, not just 404.**
  `unsignedRequest`'s read mode mapped only 404 to `null`, so a server that
  answers a missing capability with 401/403 made these methods throw instead of
  honoring their "null if not publicly readable" contract. Reads now resolve
  401/403 to `null` alongside 404.
- **`mapError` now maps 403 and 415.** A bare 403 fell through to the base
  `WasError`, so `instanceof AuthRequiredError` missed an authenticated-but-
  forbidden response; 403 now maps to `AuthRequiredError` and 415 (unsupported
  media type) to `ValidationError`.

### Added

- **Streaming pagination iterators for large listings.** `list()` /
  `publicListCollection()` buffer the entire collection in memory; for large
  collections, four new async iterators stream one page at a time and allow
  stopping early (following `next` on demand, in constant memory):
  `Collection.listPages()` / `Collection.listItems()` and
  `WasClient.publicListCollectionPages()` /
  `WasClient.publicListCollectionItems()`. The `*Pages()` variants yield each
  `CollectionResourcesList` page; the `*Items()` variants flatten those into
  individual `ResourceSummary` entries. Unlike the buffering methods, the
  iterators yield nothing (rather than `null`) when the collection is
  missing/unauthorized.

## 0.9.2 - 2026-06-28

### Fixed

- Update to `@interop/http-client@1.0.4`, fixes `json` content-type parsing.

## 0.9.1 - 2026-06-27

### Fixed

- **`application/jsonl` (and other `json`-substring content-types) are no longer
  JSON-parsed on read.** `parseResource` decided a response was JSON by testing
  whether its content-type _contained_ the substring `json`, so a JSON-Lines /
  NDJSON / JSON-seq resource was run through `JSON.parse` (which throws on a
  multi-line body) instead of being returned as a `Blob`. The check now anchors
  the `json` token to the end of the media type, matching only
  `application/json` and `application/<prefix>+json` (e.g.
  `application/ld+json`, `application/edv+json`); everything else reads back as
  binary.

## 0.9.0 - 2026-06-27

### Changed

- **Encrypted collections are now marker-driven, not keys-driven**. Whether a
  collection is encrypted is decided by its declared `encryption` marker (or a
  per-handle override), letting a delegated consumer **discover** an encrypted
  collection from its Description.
  - `createCollection({ encryption: { scheme: 'edv' } })` declares the marker;
    the returned handle is pre-seeded so the first write needs no extra
    round-trip. `collection.configure({ encryption })` declares it on an
    existing collection (set-once on the server).
  - A handle with no override reads the Collection Description once (cached) to
    discover the marker; plaintext-only clients and overrides skip that read.
  - **Fail-closed:** a collection declared encrypted for which the client holds
    no keys now throws the new `EncryptionError` instead of silently reading or
    writing plaintext.
  - `HandleOptions.encryption` (new `EncryptionOverride` type) forces the
    decision per handle: `{ scheme }`, `{ scheme, keys }`, or `'plaintext'`.

### BREAKING

- `EncryptionProvider` now exposes
  `codecFor({ spaceId, collectionId, scheme, keys? })` instead of
  `resolveCodec({ spaceId, collectionId })`; core calls it only after policy has
  decided a collection is encrypted. `createEdvEncryption`'s `resolveKeys` is
  now a pure keystore: returning `null` means "no keys for this collection"
  (which now fails closed), no longer "use plaintext" -- declare plaintext by
  simply omitting the marker/override. An existing encrypted collection created
  keys-only (no marker) must be re-declared once with
  `configure({ encryption: { scheme: 'edv' } })`, or read with a per-handle
  override.

### Added

- `EncryptionError`, `EncryptionOverride`, and the `CollectionEncryption` marker
  type to the public surface; `EdvKeys` from the `@interop/was-client/edv`
  subpath.

## 0.8.0 - 2026-06-26

### Added

- **Bring-Your-Own-Storage backend registration.** The Space controller can now
  register, re-consent, and deregister an `external` storage backend (e.g. a
  wallet connecting a user's Google Drive), the write side of the spec's
  "Backends" section:
  - `space.registerBackend(registration)` -- `POST /space/:id/backends`. The
    body carries the secret-bearing `connection` (an OAuth authorization code or
    refresh token); the server returns the **sanitized** `BackendDescriptor`
    (never the secrets). Throws `ConflictError` if the `id` already exists or
    the provider is not permitted.
  - `space.updateBackend(registration)` -- `PUT /space/:id/backends/:id`, the
    re-consent / create-or-replace path. Returns the descriptor on create (201)
    or `null` on an in-place replace (204, no body).
  - `space.deregisterBackend(backendId)` -- `DELETE /space/:id/backends/:id`,
    idempotent.
  - New `registeredBackend` path builder; re-exports the registration types
    `BackendRegistration`, `BackendConnectionInput`, and
    `BackendConnectionPublic`.

### Changed

- `BackendDescriptor` (from `@interop/storage-core@^0.2.5`) now carries the
  optional `provider` and sanitized `connection` fields a registered `external`
  backend exposes (`connection.status` is `registered` | `connected` | `expired`
  | `revoked` | `unreachable`), surfaced unchanged through `space.backends()` /
  `collection.backend()` for re-consent UI.
- Bumped `@interop/storage-core` from `^0.2.2` to `^0.2.5`.

## 0.7.1 - 2026-06-15

### Added

- `space.quotas({ includeCollections: true })` requests the per-Collection
  `usageByCollection` breakdown on each backend entry, via the spec's
  `?include=collections` opt-in. Called with no argument (or
  `includeCollections: false`), `quotas()` returns the lean report without the
  breakdown, as before.

## 0.7.0 - 2026-06-14

### Added

- **Conditional writes (optimistic concurrency).** Against a backend that
  advertises the `conditional-writes` feature, a Resource carries a strong
  `ETag` validator. `resource.put(data, { ifMatch })` /
  `collection.put(id, data, { ifMatch })` perform an update-if-unchanged and
  `{ ifNoneMatch: true }` a create-if-absent; `resource.delete({ ifMatch })`
  deletes only if unchanged. A failed precondition throws the new typed
  `PreconditionFailedError` (HTTP 412, mapped from the `precondition-failed`
  problem type). Reads surface the validator: `resource.meta()` returns an
  `etag`, and `put` / `add` return the new `etag`. Recover from a 412 by
  re-reading the current `etag`, re-applying the change, and retrying.
- **The EDV `sequence` is now enforced (lost-update-safe).** On an encrypted
  collection the EDV codec drives conditional writes automatically: each
  `put`/`add` pre-reads the current envelope, advances its `sequence`
  (previous + 1), and pins the write to the server's current `ETag` via
  `If-Match` (a fresh insert is guarded by `If-None-Match: *`). A stale write
  surfaces as a `PreconditionFailedError` rather than the old advisory
  last-writer-wins. Against a backend without `conditional-writes` (no ETag) it
  degrades to advisory. The codec seam gains an optional
  `ResourceCodec.conditionalWrites` flag and `EncodedWrite.ifMatch` /
  `ifNoneMatch`. Uses the `precondition-failed` type from
  `@interop/storage-core@^0.2.2`.

- Encrypted collections (EDV-over-WAS), Increment 2: a pluggable **resource
  codec** seam folds client-side encryption into the ordinary
  `Collection`/`Resource` handles. Construct a `WasClient` with an `encryption`
  provider and `collection.add()` / `put()` / `get()` transparently encrypt and
  decrypt on any collection the client holds keys for. The encrypting codec
  (`createEdvEncryption`) is on the opt-in `@interop/was-client/edv` subpath so
  plaintext consumers keep the crypto graph out of core. Core exports the seam
  types (`ResourceCodec`, `EncryptionProvider`, `EncodedWrite`); the default is
  an identity codec, so plaintext behavior is unchanged.

  The switch is **keys**: a handle encrypts a collection exactly when the
  `encryption` provider's `resolveKeys` returns keys for it -- a per-collection
  client concern, not a backend feature, so it needs no backend round-trip.
  Encrypted collections are a stricter, documents-only contract: `add()` mints
  an EDV id and `put()` rejects human-readable ids; `setName`/`setTags` are
  forbidden (server-visible plaintext); small binaries are stored as a single
  JWE and larger ones rejected; `getText`/`getBytes` are raw (do not decrypt).

### Changed

- `BackendDescriptor` (re-exported from `@interop/storage-core@^0.2.0`) now
  carries an optional `features` capability array, surfaced unchanged through
  `collection.backend()` and `space.backends()`. `features` advertises optional
  server affordances (e.g. `conditional-writes`). No API change -- the field
  flows through the existing descriptor type; documented in the README and the
  method JSDoc.

## 0.6.0 - 2026-06-14

### Added

- `Resource.put()` now guesses a binary write's `Content-Type` from the resource
  id's file extension when none is supplied (and the data carries no
  `Blob.type`), for the common static-web types (`html`, `css`, `js`/`mjs`,
  `json`, `svg`, `png`, `jpg`/`jpeg`, `gif`, `webp`, `ico`, `woff2`, `txt`,
  `wasm`) -- so `collection.resource('index.html').put(bytes)` is sent as
  `text/html`. An explicit `contentType` (or a non-empty `Blob.type`) still
  wins, and an unrecognized/absent extension sends no header (the server then
  applies its own required-`Content-Type` rule). Implemented with a tiny inline
  table to avoid a `mime-db`-sized dependency. `Collection.add()` is unaffected
  (its id is server-generated, so there is no extension to read).
- Encrypted collections (EDV-over-WAS), Increment 1, on the opt-in
  `@interop/was-client/edv` subpath. `WasTransport` is an `@interop/edv-client`
  `Transport` that maps EDV document operations onto ordinary WAS resource CRUD,
  so client-side end-to-end encryption works against any WAS server with no
  server changes (the server stores opaque JWE envelopes; keys stay
  client-side). Documents-only scope (`insert` / `update` / `get`); blinded
  query, index updates, and chunked streams require server-side EDV affordances
  and are not yet supported. Also exports `EDV_CONTENT_TYPE`.
- A live-server integration test tier (`test/integration/`, run with
  `pnpm test:integration` against a `TEST_SERVER_URL`), with an EDV-over-WAS
  encrypt/write/read/decrypt round-trip. Skips when `TEST_SERVER_URL` is unset.

## 0.5.0 - 2026-06-13

### Added

- `collection.backend()` reads the storage backend a collection is stored on
  ("Collection Backend Selected", `GET /space/{id}/{cid}/backend`); returns a
  `BackendDescriptor`.
- `collection.quota()` reads the collection's storage usage report, scoped to
  its backend (spec "Quotas", `GET /space/{id}/{cid}/quota`); returns a
  `BackendUsage`.

### Changed

- `was.listSpaces()` is now functional against the reference server (which
  implements `GET /spaces/`). It returns a `{ url, totalItems, items }` listing
  of the spaces visible to the wrapped signer (per-controller visibility; an
  unauthorized caller gets an empty list rather than an error). No API change --
  the method shape was already in place.

## 0.4.0 - 2026-06-13

### Added

- `space.backends()` reads the storage backends available within a space
  (`GET /space/{id}/backends`); new `BackendDescriptor` type.
- `space.quotas()` reads the space's per-backend storage usage report
  (`GET /space/{id}/quotas`); new `SpaceQuotaReport` / `BackendUsage` /
  `StorageLimit` / `CollectionUsage` types.
- `resource.meta()` reads a resource's metadata object
  (`GET .../{resource_id}/meta`); `resource.setMeta({ custom })` replaces the
  user-writable `custom` object (`PUT .../meta`), with `resource.setName()` /
  `resource.setTags()` read-modify-write convenience wrappers. New
  `ResourceMetadata` / `ResourceMetadataCustom` types.
- New error subclasses `ConflictError` (409 `id-conflict` / `reserved-id` /
  `unsupported-backend`), `PayloadTooLargeError` (413 `payload-too-large`), and
  `QuotaExceededError` (507 `quota-exceeded`).
- Unauthenticated public-read methods `was.publicRead({ resourceUrl })` and
  `was.publicListCollection({ collectionUrl })` for consuming `PublicCanRead`
  links with no authorization (an unsigned plain `fetch`). Both go through a new
  low-level `unsignedRequest()` helper.
- Path builders `spaceBackends` / `spaceQuotas` / `resourceMeta`.

### Changed

- Adopt `@interop/storage-core` for the shared WAS wire model and error
  vocabulary. `src/types.ts` now re-exports the data-model shapes
  (`SpaceDescription`, `CollectionDescription`, `BackendDescriptor`,
  `ResourceMetadata`, the quota shapes, etc.) and the `Action` / `ActionInput`
  vocabulary from core, keeping only the client-local shapes (`Json*`,
  `AddResult`, `HandleOptions`, `GrantOptions`, `RequestInput`); the package's
  public type surface is unchanged except for two renames below. `mapError()`'s
  problem-kind dispatch is now keyed off core's `ProblemTypes` registry rather
  than hardcoded `type`-fragment strings.
- **Rename:** the collections-in-a-space listing (`space.collections()`) is now
  `CollectionsList` (was `CollectionListing`), and the resources-in-a-collection
  listing (`collection.list()`) is now `CollectionResourcesList` (was
  `ResourceListing`). This removes a name collision with the server's use of
  `CollectionListing`.
- `SpaceDescription.controller` is now typed `IDID` (a `did:${string}` branded
  string) rather than a bare `string`, matching the server's wire type.
- `mapError()` now dispatches on the `application/problem+json` `type` URI (the
  spec's Error Type Registry) when present, falling back to the HTTP status.
  `WasError` carries the raw problem-kind `type` URI as a new field. This lets,
  for example, a 507 `quota-exceeded` map to `QuotaExceededError` rather than
  the `WasServerError` 5xx catch-all.
- `Collection.configure()` now applies the reserved-path-segment guard, so a
  handle built directly on a reserved id (e.g. `space.collection('export')`)
  rejects with a `ValidationError` instead of PUTting.
- `SpaceDescription` and `CollectionDescription` gain an optional `url`
  property; `CollectionDescription` also gains an optional `backend` property.
  These populate as the reference server lands the spec's server-managed fields.

### Fixed

- `createSpace()` JSDoc no longer claims the server requires `name` (it is
  optional in both the spec and the reference server).

## 0.3.0 - 2026-06-09

### Added

- `isPublic()`, a read-only convenience that returns `true` when the Space,
  Collection, or Resource has a `{ type: 'PublicCanRead' }` policy -- that is,
  when it has been made public via `setPublic()` (or an equivalent `setPolicy()`
  call). It's meant to drive data-browser style UI, to show a "This
  space(/collection/resource) has been shared publicly" type of icon.

## 0.2.0 - 2026-06-06

### Added

- Access-control policy methods on the `Space`, `Collection`, and `Resource`
  handles: `getPolicy()`, `setPolicy(policy)`, `clearPolicy()`, and the
  `setPublic()` convenience (sugar for `setPolicy({ type: 'PublicCanRead' })`)
  for the "share via public link" case. `setPolicy()` is the generic,
  forward-compatible primitive; `setPublic()` is sugar over it.
- `space.linkset()` / `collection.linkset()` read the RFC9264 linkset (policy
  discovery); `SpaceDescription` / `CollectionDescription` gain an optional
  `linkset` property.
- New exported types `PolicyDocument`, `LinkSet`, `LinkSetEntry`; path builders
  `spacePolicy` / `collectionPolicy` / `resourcePolicy` and `spaceLinkset` /
  `collectionLinkset`.

### Changed

- `ImportStats` gains `policiesCreated` / `policiesSkipped` (policies now
  round-trip through space export/import on the reference server).

## 0.1.0-0.1.1 - 2026-06-06

### Added

- Initial implementation of the Wallet Attached Storage client.
- `WasClient` wrapping an `@interop/ezcap` `ZcapClient`, with `fromSigner()`
  convenience constructor.
- Lazy navigational handles: `Space`, `Collection`, `Resource`, with
  self-lifecycle (`describe`/`configure`/`delete`) and contained-item verbs
  (`add`/`get`/`put`/`list`).
- First-class JSON and binary resources (auto content-type detection on write;
  auto-parse plus `getText()`/`getBytes()` on read).
- Delegation: the general `was.grant()` primitive, `space`/`collection` grant
  sugar, `fromCapability()`, and capability-bound handles.
- `space.export()` / `space.import()`.
- Typed error hierarchy (`WasError` base plus `NotFoundError`,
  `ValidationError`, `AuthRequiredError`, `NotImplementedError`,
  `WasServerError`) with null-on-404 read semantics and idempotent `delete()`.
- Reserved path-segment id guard on `createCollection`/`put`.
- The `was.request()` signed escape hatch.
