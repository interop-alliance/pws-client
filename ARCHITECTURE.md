# Architecture

Internal design of `@interop/pws-client` -- the layering, the request lifecycle,
the encryption seam, and the invariants that hold it together. For API usage see
the [README](./README.md); for toolchain and code style see
[AGENTS.md](./AGENTS.md).

## Layering

Three layers with a strict downward dependency rule:

```
src/*.ts            Public handle classes + contracts
  PwsClient, Space, Collection, Resource
  codec.ts (interfaces only), errors.ts, types.ts, index.ts
  zcapClient.ts (zcapClientForSigner, the one ZcapClient construction site)
        |
        v
src/internal/*.ts   Transport and orchestration
  request, service, write, content, paths, layout, conditional, codec
  (identity + resolver), features, policy, grant, revoke, pagination,
  describe, reserved, mapError
        |
        v
external deps       @interop/ezcap, @interop/storage-core,
                    @interop/http-client, ...

src/did-url.ts      DID URL subpath (sibling, loaded on demand)
  createTargetDereferencer, TARGET_CACHE_TTL
  The built-in dereferencer of a did:webvh DID URL capability target.
  Imports core (errors.ts, types.ts, internal/memo.ts) and
  @interop/did-method-webvh. PwsClient.ts reaches it only through import().

src/identity/*.ts   Data-identity subpath (sibling, opt-in)
  agents (agentsFromSecret, agentsFromSeed, agentsFromKeyAgent,
  ProfileAgents, ProfileKeyAgreementKey, BOOTSTRAP_HANDLE,
  BOOTSTRAP_KEY_NAME), keyResolver
  (singleKeyResolver)
  The did:key data-identity derivation: a controller secret or 32-byte seed
  to a did:key CapabilityAgent, a ZcapClient (built through
  zcapClientForSigner), and the X25519 key agreement key an encrypted
  collection decrypts with. Imports core (zcapClient.ts) and
  @interop/capability-agent + @interop/x25519-key-agreement-key.

src/edv/*.ts        Encryption subpath (sibling, opt-in)
  EdvCodec, encryption/transportFactory, PwsTransport, docCipher,
  epochCrypto/epochKeys/epochRoster, recipients, descriptorStore,
  logGovernedDescriptorStore
  Implements the interfaces in src/codec.ts; imports internal/* and the
  crypto deps (@interop/edv-client/core, @interop/minimal-cipher,
  @scure/base).
  logGovernedDescriptorStore is the one edv module that imports src/log/
  (the resourceLogStore adapter) and @interop/vh-resource-log (the verifier).
  new PwsTransport(...) is called only from transportFactory. encryption
  builds that factory, and docCipher loads it through import() when a caller
  names a Space. index.ts also re-exports the class, for callers driving an
  EdvClient directly, so importing ./edv evaluates the transport module and
  importing ./edv/core does not.
  Three barrels over those modules: cipher.ts is the ./edv/cipher entry and
  names the log-free offline exports (resourceDescriptorStore, not
  collectionDescriptorStore, which reads through a live handle, and not the
  log-governed stores); core.ts is the ./edv/core entry, which re-exports
  cipher.ts and adds logGovernedDescriptorStore and
  logGovernedCollectionDescriptorStore on top; index.ts is ./edv, which
  re-exports core.ts and adds encryption, transportFactory, PwsTransport,
  collectionDescriptorStore, acquire and refresh on top.

src/sync/*.ts       Sync subpath (sibling, opt-in, crypto-free)
  port (createPwsSyncPort), types (PwsSyncPort, DocCipher, MasterState,
  SyncStatus), predicates (the err.name classifiers), cid,
  plaintextCipher, envelope, provisioning
  Imports core (PwsClient, errors, internal/conditional) and one crypto-free
  constant module (src/edv/constants.ts, for EDV_SCHEME_VERSION), nothing
  else under src/edv/; src/edv/docCipher.ts imports its DocCipher/envelope
  types.

src/log/*.ts        Resource-log subpath (sibling, opt-in)
  logStore: the PWS binding of @interop/vh-resource-log's ResourceLogStore
  port (the resourceLogStore adapter, over a Resource's body or a
  Collection's /meta/log history log via Collection.getHistoryLog /
  putHistoryLog; LOG_CONTENT_TYPE re-exported from internal/content); a
  lost CAS race rethrows as the library's ResourceLogConflictError with the
  transport's PreconditionFailedError as cause
```

The load-bearing rule: **core does not import `src/edv/`, and neither do
`src/sync/` or `src/log/`** (the one exception is `src/edv/constants.ts`, which
itself reaches only core). The package ships ten entry points in the
package.json exports map: `.`, `./paths`, `./paths/layout`, `./log`, and
`./sync` are the core client. `./edv/cipher`, `./edv/core`, `./edv`, and
`./identity` are the four that leave core. `./did-url` is the tenth, described
below. `./edv/cipher` is the log-free part of the offline half: the codec, the
doc ciphers, the key epochs, the recipient operations,
`resourceDescriptorStore`, and the blinding keys, none of which need a server or
a resource log. `./edv/core` is that entry plus the log-governed descriptor
stores, which read through a resource log verified by
`@interop/vh-resource-log`; still no server in the graph, but that verifier (and
thereby `@interop/did-method-webvh`) is. `./edv` is `./edv/core` plus the
modules that do talk to a server (`PwsTransport`, `createEdvEncryption`,
`collectionDescriptorStore`, descriptor acquisition and refresh). Between them,
these entries pull the encrypted-collection graph (`@interop/edv-client/core`,
`@interop/minimal-cipher`, `@interop/x25519-key-agreement-key`), and
`./identity` pulls `@interop/capability-agent` and
`@interop/x25519-key-agreement-key` for its did:key derivation. `./log` is the
one core entry with a crypto dependency of its own: it is the PWS binding of
`@interop/vh-resource-log`'s store port, and that library's graph includes
`@interop/did-method-webvh` and `@noble/curves` -- the hashing and proof kernel
only, with no DID resolution. `src/codec.ts` and `src/sync/types.ts` define
their seams as pure interfaces, so plaintext consumers never load the crypto
dependency graph. The dependency between the `edv` and `sync` opt-in subpaths
points one way: `src/edv/docCipher.ts` implements the `DocCipher` interface that
`src/sync/types.ts` declares. `test/node/import-graph.test.ts` walks the static
imports of each core entry and fails on any reach past this rule; `./identity`,
like `./edv`, is not walked, since neither is a core entry.

A second rule, one level further in, walks `./edv/core` itself and asserts it
reaches no transport module and none of the HTTP packages
(`@interop/http-client`, `@interop/http-signature-zcap-invoke`,
`@interop/ezcap`). That walk counts runtime edges only: a type-only import is
erased at build time, and `edv/EdvCodec.ts` legitimately names `PwsTransport` as
a type. The core-entry rule above counts type imports on purpose, since a type
reach into `edv/` is the first step of a runtime one.

A third rule, one level further in still, walks `./edv/cipher` and asserts the
same as the second rule plus one more thing: no reach into
`edv/logGovernedDescriptorStore.ts`, `edv/acquire.ts`, any `src/log/` module, or
`@interop/vh-resource-log` / `@interop/did-method-webvh`. `edv/EdvCodec.ts` does
still reach `@interop/storage-core` through `internal/content.ts` (for
`isJsonContentType`), independent of the log-governed split; that edge is not
part of this rule.

A fourth rule holds `./paths` itself off the transport graph. Its static closure
must hold no transport module or HTTP package and make no dynamic import, since
an offline consumer imports the entry for one URL builder.

A fifth rule walks `./paths/layout` and asserts its static closure holds no
external package at all: exactly `paths/layout.ts`, `internal/layout.ts`, and
`errors.ts`. The entry is the dependency-free part of the `./paths` grammar, for
a consumer that validates one URL (an onboarding query naming a base server URL,
a record envelope naming a Space) under plain Node ESM, where
`sideEffects: false` buys nothing and the whole closure evaluates. `./paths`
keeps `@interop/storage-core` (the Reserved Path Segment Registry behind
`internal/reserved.ts`) and `@interop/zcap` (the root capability grammar), and
the rule's guard checks it still reaches both. Two placements make the light
entry possible. The layout grammar lives in `internal/layout.ts`, and
`internal/paths.ts` builds on it. `mapError` and its `ProblemTypes` table live
in `internal/mapError.ts`, apart from the class hierarchy in `errors.ts`, so the
error classes the layout builders throw load with no dependency of their own.

`./edv` reaches `@interop/edv-client` through that package's transport-free
`./core` entry (`EdvClientCore`, `EdvDocumentCipher`, `assertDocId` and the
abstract `Transport`), not through its root. The root also carries `EdvClient`
and `HttpsTransport`, which load `@interop/http-client` and
`@interop/http-signature-zcap-invoke` at module scope. This package brings its
own transport, `PwsTransport`, and uses neither class, so importing the core
entry keeps both HTTP packages out of the graph. The two `core` entries are the
same idea at two levels: `@interop/edv-client/core` keeps a consumer of that
package off its HTTP transport, and `@interop/pws-client/edv/core` keeps a
consumer of this one off its own.

Every `ZcapClient` this package builds -- for invocations and delegations alike
-- comes from one construction site, `zcapClientForSigner` in
`src/zcapClient.ts`, hard-coded to `eddsa-jcs-2022`. `PwsClient.fromSigner` and
every `./identity` derivation build their client there, so within this package
there is exactly one place that could disagree with the suite the server
verifies. A `ZcapClient` the caller constructs and passes to the `PwsClient`
constructor is the caller's responsibility.

`./did-url` (`src/did-url.ts`) is the built-in dereferencer of a `did:webvh` DID
URL capability target. It is the one module that imports
`@interop/did-method-webvh` for DID resolution. The main entry reaches it
through one dynamic `import()` in `PwsClient.ts`, made the first time a request
needs a dereferencer and the client was given no `dereferenceTarget`. A bundler
puts a dynamic import in a chunk of its own, so a client that passes its own
hook, or meets no DID URL, loads no DID library. The sixth rule in
`test/node/import-graph.test.ts` holds the main entry's static closure free of
`did-url.ts` and the package, and pins that dynamic edge by name. `./paths`
stays offline and imports nothing from `./did-url`.

### Subpaths, not packages

The core/encrypted split is by subpath within one package, not by splitting the
repo into a core client and an encrypted client built on it. Decided 2026-08-22;
the reasons, so the split is not re-proposed without new facts:

- ESM subpath entries already give runtime isolation. A consumer that imports
  `@interop/pws-client` never evaluates `src/edv/`, bundler or not, so the
  isolation does not depend on tree-shaking (which Metro does poorly).
- A package boundary would fall on seams that are private today. `src/edv/`
  imports `internal/content`, `internal/conditional` and `internal/indexSchema`;
  a separate package would have to import them as public, semver-bound exports
  of the core package, freezing exactly the modules the content and
  conditional-write work is still reshaping.
- Every codec-seam change would become a two-package release train, and the
  tests that drive the codec through a real `Collection` would need a published
  testing subpath.
- Nothing asks for what a package split adds beyond subpaths: install-time
  isolation (the crypto packages absent from a core-only consumer's
  `node_modules` and audit surface) and independent versioning. Both wallets and
  was-react use the encrypted side, and the server does not depend on pws-client
  at all.

Revisit when any of these arrives: a core-only consumer that needs the crypto
packages out of its install, the encrypted side needing a release cadence
different from core, or a second `EncryptionProvider` implementation (at which
point `src/edv/` is one of several providers and a package per provider is the
natural shape). The seam is already clean, so the split would be mechanical
then; doing it earlier promotes internals to public API for no consumer.

The `./edv/core` split is a further use of this decision, one level in. An
offline consumer -- `@interop/wallet-backup`, decrypting archived bytes with no
server in reach -- wanted the transport modules out of its import graph without
promoting `src/edv/`'s internals to public API, and a subpath entry gave it
exactly that. That consumer does not meet either revisit criterion above: it
still wants the crypto packages installed, and only wants them out of its
runtime graph.

`./edv/cipher` is the same idea one level further in: a consumer with no
resource log to verify either wanted `@interop/vh-resource-log` and
`@interop/did-method-webvh` out of its import graph too, without a second
package and without losing `./edv/core`'s log-governed descriptor stores for
everyone else. `./edv/core` re-exports `./edv/cipher` rather than duplicating
its export list, so the two entries cannot drift.

## The handle model

`PwsClient` (spaces repository) creates `Space` handles, which create
`Collection` handles, which create `Resource` handles. Handle construction does
**no network I/O**; requests happen only when a method is called.

All handles share one `ClientContext` by reference (`src/internal/request.ts`):
`{ zcapClient, controllerDid, encryption?, service, serviceAt, dereferenceTarget, openedOn? }`.
The context holds no base server URL. The client does, as `baseServerUrl`. Each
handle carries the absolute URL it addresses: `Space.url`, and `Collection.url`
and `Resource.url` derived beneath the Space URL the handle was opened on
(`spaceUrl` is also a field of `Collection` and `Resource`). `service` is the
client's memoized service discovery (see Service discovery). `serviceAt(url)` is
the discovery of the server that answers `url`, which may be another server. A
grant in DID URL form reads it (see invariant 5 below). `controllerDid` is a
lazy getter over the wrapped client's invocation signer, so a client that holds
only a delegation signer can still build handles and `grant()`; it throws only
where it is read (`createSpace`'s controller default and `rootCapability`'s
client-side controller). `openedOn` is the Space's root DID URL and the Space
URL it dereferenced to. Only the context of a handle opened with `fromDidUrl()`
has it, and `send()` reads it (see Lifecycle of an authenticated request).
Per-handle state on top of that:

- A bound `capability` (delegated zcap) flows from parent to child as the
  default (`options.capability ?? this.#capability`). A per-handle `encryption`
  override flows the same way: `spaceAt(url, { encryption })` is the default for
  `space.collection(id)`, which is in turn the default for
  `collection.resource(id)`. `createCollection` is the exception -- the handle
  it returns reflects the collection's own `encryption` declaration, not the
  Space handle's default.
- `Collection` owns a memoized `CodecHolder`; `collection.resource(id)` hands
  children a resolver thunk so they share the parent's memoized codec (and its
  `reset()`). A standalone `Resource` resolves its own. Codecs stay per-handle:
  a handle may carry an encryption override.
- `PwsClient.fromDidUrl(didUrl, options)` is the async sibling for a DID URL
  that no capability names. It dereferences `didUrl`, and the Space's root DID
  URL when `options.spaceDidUrl` gives one, through `dereferencedTarget`. It
  builds the handle with the same `handleBeneath` function `fromCapability`
  uses. The handle's `ClientContext` comes from `contextOpenedOn` in
  `internal/request.ts`. It is a per-handle object that inherits from the
  client's context with `Object.create`, so the lazy `controllerDid` getter is
  not read. It adds `openedOn`, the Space's root DID URL with its Space URL, and
  child handles pass that context on. The handle also carries the root DID URL
  as `didUrl`. `spaceAt()` and `collectionAt()` stay synchronous and https-only.
  The client's own context has no `openedOn`, so handles from `spaceAt()` are
  unaffected.
- `PwsClient.fromCapability(zcap, options)` is async. It reads the Space off the
  capability's delegation chain root (`chainRootTarget`, then `spaceUrlAtRoot`,
  the two halves of `spaceUrlOf`). Both the root's target and the capability's
  own `invocationTarget` first pass through `dereferencedTarget` in
  `internal/request.ts`. That function returns an https target as it is, with no
  call to the hook, and maps a DID URL target through the context's
  `dereferenceTarget`. So an https grant resolves offline, and a grant in DID
  URL form costs a dereference. The two are dereferenced independently, so a
  chain that mixes the forms still yields a handle, and the server refuses its
  requests. The root id is `urn:zcap:root:` plus the encoded Space URL, taken
  from the first entry of the delegation proof's `capabilityChain` (the proof
  carrying one, wherever it sits in a proof set), else from `parentCapability`,
  else from the zcap's own `id` when it is a root zcap. The root's target is
  taken to be the Space URL: a Space URL has no shape of its own, so the client
  cannot tell a Space root from a Collection root, and only a root whose target
  cannot be a Space URL at all throws `ValidationError`. The server, which knows
  its hierarchy, refuses the rest (a revocation whose chain does not root in the
  Space, a handle's requests beneath a URL that is no Space). It then parses
  `invocationTarget` back into a handle at the right depth via
  `parseSpaceTarget({ spaceUrl, target })`, forwarding `options.encryption` as
  the handle's override (a resource-scoped capability cannot read the Collection
  Metadata object, so an encryption-capable client needs the override to resolve
  a codec at all). A target outside the Space throws `ValidationError`, as does
  a target not in canonical form: `send` matches request URLs against the target
  by string prefix, so a handle built on an upper-case host or an explicit
  default port could invoke nothing. A capability from another party needs no
  server known in advance, since the Space URL comes from the capability itself.
- `PwsClient.spaceAt(spaceUrl, options)` opens a handle on an absolute Space URL
  after canonicalizing it (`canonicalSpaceUrl`: trailing slash added, host
  lower-cased). A received Space URL is never checked against the base.
  `PwsClient.space(spaceId, options)` is the synchronous by-id route to
  `spaceAt` of `{base}space/{spaceId}/`. `PwsClient.collectionAt(url, options)`
  opens a Collection by URL, splitting it into its parent (the Space URL) and
  its last segment (the id) with `splitCollectionUrl`. A Space URL may be an
  origin root, so `Space.id` is `undefined` there. `createSpace` returns
  `spaceAt` of the create response's `Location`, resolved against the Spaces
  Repository URL when relative. A response without `Location` throws
  `PwsServerError`. `PwsClient.revoke(zcap)` derives the Space from the chain
  root the same way and posts to the Space's revocation endpoint.

## Service discovery

`src/internal/service.ts` implements the spec's Service Description section. The
server-level URL graph is rooted in one document, the service description. A
client has two entry points. The usual one is built from a base server URL, and
`readServiceDescription` reads `{base}service` with an unsigned `GET`. The other
is `PwsClient.forSpace({ spaceUrl })`, for a server that is a single fixed Space
with no id and no base. `discoverService` first sends an unsigned `HEAD` to the
Space URL and follows the `Link: <...>; rel="service"` header on the response,
then calls `readServiceDescription` on the linked URL. The spec fixes no path
for the document on such a server, so that client assumes none. Discovery stays
on the origin of the probed URL. A probe redirected to another origin is refused
before its status or headers are read, the linked URL must be on the same
origin, and `readServiceDescription` does not follow a redirect. The probed URL
can come from an untrusted party (the DID document behind a grant in DID URL
form). These rules keep its server from directing the `GET` to another address,
and from learning what an internal address answers. The redirected `HEAD` itself
is still sent, and the probed URL may name an internal host directly, so a
server-side agent still needs egress controls. The document is parsed as
storage-core's `ServiceDescription`. The advertised `spaces` URL is a container,
so `selectServiceVersion` supplies its trailing slash when the description omits
it (`canonicalContainerUrl`): the bare form only 308-redirects, which a signed
request cannot follow.

`selectServiceVersion` applies the spec's client rules. It selects under two
`specs` keys, compared as opaque strings. Under `https://w3id.org/pws` it picks
the newest entry in `SUPPORTED_PWS_VERSIONS`, which today holds only `"0.5"`.
Under the zCap authorization profile, `https://w3id.org/pws/authz-profile`, it
picks the newest entry in `SUPPORTED_AUTHZ_PROFILE_VERSIONS`, which today holds
`"0.2"` and `"0.1"`. Version `0.2` adds capability caveats and the `zcapCaveats`
member of the entry. The companion specifications are optional. For each key of
`SUPPORTED_COMPANION_VERSIONS` (encrypted collections, replication, the client
annex and the wallet profile, each at `"0.1"`) it picks the newest listed entry,
and a server that lists none has no chosen entry for that key. It ignores other
keys and entries without a string `version`. A server must list a version the
client speaks under both required keys. One that lacks it under one of them is
refused with `IncompatibleServerError`, whose message names the offered
versions. The profile describes the credential the client already builds, an
Ed25519 `did:key` capability invocation with the `Digest` header. The profile
anchors are
[Performing Authorized API Calls](https://w3c-ccg.github.io/portable-web-spaces-spec/authz-profile/#performing-authorized-api-calls)
and
[Request Body Integrity](https://w3c-ccg.github.io/portable-web-spaces-spec/authz-profile/#request-body-integrity-digest-header).
Each chosen entry's `features` must be an array of strings. A malformed one
refuses the server on a required entry, and a companion entry that carries one
is treated as absent. The PWS entry's `spaces` must also be an absolute URL,
since the client acts on it. The chosen entries are returned as
`ServiceInfo.entries`, keyed by specification identifier.
`hasFeature({ spec, feature })` reads the entry for `spec` and answers `false`
for a `spec` with no chosen entry, which is an unlisted companion or a
specification the client does not know. The `instance` member is not read.

`PwsClient` memoizes discovery in a `Memo` and exposes it as `pws.service()`.
`rawRequest` awaits `context.service()` before it signs, so every signed request
passes the gate. That includes `send`, `pws.request()`, codec-driven requests,
`PwsTransport`, and the sync port. Unsigned public reads take absolute URLs that
may be on another server, so they are not gated.

`send()` also answers, without sending, a request whose URL lies outside the
attached capability's `invocationTarget`. The signer would refuse to invoke the
capability there (confused-deputy protection), and the server would mask the
unauthorized request as a 404, so the request takes the 404 translations
locally: `null` for a `read` or `idempotent` request, `NotFoundError` otherwise.
The check is `isValidTarget` from `@interop/zcap`, the rule the server's
verifier applies (the target is a RESTful prefix of the URL, or equal to it, as
a plain string comparison), so the two cannot disagree on host case or a default
port. A DID URL target is dereferenced first with `dereferencedTarget`, and the
request URL is compared with the https URL it names. A target that cannot be
dereferenced rejects with `TargetDereferenceError` whatever the 404
translations. This is what makes codec discovery under a resource-scoped
capability fail closed with `EncryptionError` instead of a generic transport
error.

When the context has `openedOn`, `send()` first runs `checkOpenedLocation`. It
dereferences the Space's root DID URL again and compares the result with the
handle's Space URL. When they differ, the request rejects with
`TargetDereferenceError` and nothing is sent, on reads and idempotent deletes
too. Every URL of the handle lies under its Space URL, so the request URL itself
is not parsed. A handle from `fromDidUrl()` keeps the https URLs it resolved and
does not re-locate itself. The caller opens a new handle.

For a chain rooted at a DID URL, a request outside the target first goes through
`checkRootLocation`, which dereferences the root too. Every URL of a handle lies
under its Space URL, so a request URL outside the root's current URL comes from
a handle that addresses another location, usually one built before the Space
moved. It rejects with `TargetDereferenceError` and does not take the 404
translations, which would report the Space's documents as absent. The two
dereferences are separate calls of the hook, so one answer can be older than the
other. A DID URL target that dereferences outside the root's URL is refused the
same way. The Collection Metadata write guard runs the same check before it
reports `SpaceGrantRequiredError`. A grant on the Space names its root as its
target, so the root is not dereferenced again.

Failure classes:

- `IncompatibleServerError` -- no `service` link on the probe response (a server
  that predates v0.5; the client does not fall back to v0.4), a probe redirected
  to another origin, a `service` link on another origin than the probed URL, a
  redirect from the service URL, a non-2xx or non-JSON document, a document
  without `url` or `specs`, no understood version, or a malformed `spaces` /
  `features` on the chosen entry. On a client with a base, also a document that
  fails the consistency check below. `send()`'s null-on-404 read translation
  applies only to raw transport errors, so a discovery refusal still rejects
  instead of reading as `null`.
- The mapped transport error -- a network failure, or a 5xx/429 that comes
  without the link. These say nothing about the protocol.

No failure is memoized, so the next request retries discovery.

A constructor-supplied `serviceDescription` skips the fetch.

A client with a base runs `#assertDescribesThisServer` on every description,
read or supplied. The description's `url` must equal `{base}service`. Its
`spaces` member, when present, must equal `{base}spaces/`. Otherwise
`IncompatibleServerError` names both values. A supplied copy keyed wrongly, or a
base that names a different mount than the server's, would otherwise fail later
with a 404 deep in a Space. A client built by `forSpace` has no base and is not
checked.

`createSpace` and `listSpaces` address `{base}spaces/`, and throw
`NotSupportedError` before any request when the chosen entry has no `spaces`
member. On a client built by `forSpace`, `space(id)`, `createSpace` and
`listSpaces` throw `NotSupportedError`, since there is no base. `createSpace`
still trusts the `Location` of the response. A received Space URL comes from
that `Location`, a listing item, a linkset, a stored pointer, or a self-locating
DID, and is used as given.

Above a Space, the `./paths` entry holds three builders and one inverse. They
are `serviceDescriptionUrl`, `spacesRepositoryUrl` and `spaceUrlById`, each
taking a `baseServerUrl`, and `baseServerUrlOf`, which accepts the service,
Spaces Repository or Space URL. Beneath a Space, the builders each take a Space
URL (`collectionUrl({ spaceUrl, collectionId })` and its siblings). At an
origin-root Space the Collection ids `service`, `spaces` and `space` are
reserved, since they would collide with the server-level paths. The three
builders, their inverse, the two canonical forms (`canonicalBaseServerUrl`,
`canonicalSpaceUrl`), `spaceIdOfUrl` and `splitCollectionUrl` are also the whole
of `./paths/layout`, the entry with no package behind it (see "Subpaths, not
packages" under Layering).

## Lifecycle of an authenticated request

Taking `resource.put(data)` as the canonical path:

1. **Codec resolution** (`internal/codec.ts`): the memoized resolver decides
   plaintext vs encrypting. Order: per-handle override wins; no keystore means
   identity codec; otherwise read the Collection Metadata object's `encryption`
   descriptor (fail closed if unreadable) and build the encrypting codec via
   `context.encryption.codecFor(...)`.
2. **Encode** (`codec.encode`): identity codec is byte-exact pass-through; the
   EDV codec seals content into a JWE envelope and attaches its own write
   precondition. A codec may instead answer with a `ChunkedWrite` plan -- a
   write that cannot be one request -- which the insert path and the write-by-id
   path both run; the plan owns its preconditions.
3. **Conditional-write orchestration** (`internal/write.ts`, `upsertResource`):
   conditional codecs trigger a pre-read of the current document (to advance the
   EDV `sequence`); plaintext writes use the caller's explicit
   `ifMatch`/`ifNoneMatch`. A caller's explicit precondition is handed to a
   conditional codec too, which pins the write to that baseline rather than to
   its own pre-read -- and one the pre-read already contradicts is refused here
   with `PreconditionFailedError` before the write is sent.
4. **URL building** (`internal/paths.ts`): percent-encoded ids, reserved-id
   guards, and exact trailing-slash discipline.
5. **Transport** (`internal/request.ts`): the memoized service discovery is
   awaited (see Service discovery), then `zcapClient.request(...)` (ezcap) signs
   the zcap invocation. The zcap `action` is the **HTTP method**
   (`GET`/`PUT`/...), not ezcap's `read`/`write` -- PWS scopes capabilities by
   verb. The vocabulary is `GET`, `POST`, `PUT` and `DELETE`. A `HEAD` request
   is authorized as a `GET` and signs `GET` (`actionForMethod`). With no bound
   capability, ezcap synthesizes the root capability for the target URL. ezcap
   takes a `dereferenceTarget` hook on every request. It calls the hook only
   when the capability's `invocationTarget` is a DID URL, then checks the
   request `url` against the result. `pws.request()` hands ezcap the context's
   hook. `send()` has already dereferenced the target for its own check, so it
   hands ezcap a hook that returns that URL and the context's hook runs once.
6. **Error mapping** (`src/internal/mapError.ts`): `mapError` dispatches on the
   `application/problem+json` type URI (from `@interop/storage-core`'s
   `ProblemTypes`), falling back to HTTP status, onto the class hierarchy in
   `src/errors.ts`.

Reads mirror this: signed GET, then
`codec.decode(response, expectedId, context)`, where `context` is the same
signed-request escape hatch a chunked write runs on. `getText`/`getBytes`
deliberately bypass the codec (they never decrypt);
`getWithEtag({ as: 'text' })` is the codec-aware text read, projecting the
decoded value through the content layer's `decodedText` (the inverse of
`parseResource`'s content-type rule). `getStream` is the streaming read. It
calls the codec's optional `decodeStream` with the same arguments, and falls
back to `decode` plus the content layer's `decodedStream` when a codec lacks it.

### The 404-vs-null convention

PWS masks unauthorized as 404, so a 404 means "missing OR not visible to you".
Read-shaped methods (`get`, `list`, `describe`, `Resource.meta`,
`Collection.meta`, policy reads) resolve that to `null`; write-shaped calls
throw `NotFoundError`. This ambiguity drives the fail-closed rules below.

## The codec seam

- `src/codec.ts` -- the contract: `ResourceCodec` (`encode`/`decode` for
  content, the optional `decodeStream` for a streaming read,
  `encodeMeta`/`decodeMeta` for the custom name/tags metadata, plus a
  `conditionalWrites` flag) and `EncryptionProvider` (`codecFor`, which is
  **keys-only**: it supplies key material but never decides whether a collection
  is encrypted -- the Collection Metadata object's `encryption` descriptor does;
  plus the optional `canRoute`, the provider's pure answer to whether a
  just-declared descriptor is one `codecFor` could route as it stands, which
  `Space.createCollection` consults before pinning a new handle to that
  descriptor as its override. A provider without it routes every descriptor.
  Core never tests a scheme name itself). `encodeMeta`/`decodeMeta` serve both
  metadata levels, and the caller states which slot it is on: the Resource
  `/meta` pair passes `{ kind: 'resource', id }`, the Collection `/meta` pair
  `{ kind: 'collection' }` (a reader that does not know the resource id passes
  `{ kind: 'resource' }` and still gets resource-slot validation). Both go
  through `readMeta` / `writeMeta` in `src/internal/meta.ts`. `encodeMeta` also
  surfaces the `epoch` its envelope sealed under, which `Collection.setMeta`
  forwards as the PUT body's top-level stamp (a plaintext codec surfaces none,
  and the server then clears the stamp).
- `src/internal/codec.ts` -- the identity codec and the resolver policy.
- `src/edv/EdvCodec.ts` -- the encrypting implementation and the builds that
  produce one (`buildEdvCodec`, `encryptOnlyEdvCodec`).
- `src/edv/encryption.ts` -- the `createEdvEncryption` factory, the online half
  of the seam.

`encode` is a single-request transform in the ordinary case, with two
qualifications.

The first is the escape hatch for a payload one request cannot carry. `encode`
returns either an `EncodedWrite` or a `ChunkedWrite` plan (`isChunkedWrite`
discriminates them). A plan carries the resource id it will write to and an
`execute` method; `insertResource` runs it over a `CodecRequestContext` -- the
handle's signed `request` primitive -- instead of sending one request. That
`request` goes through the same mapped `send` path core uses, so a codec-driven
write fails with the typed `PwsError` subclasses the calling method documents
(the raw `HttpResponse` still comes back, and the typed errors carry the HTTP
`status`, so a status-dispatching driver such as `PwsTransport` is unaffected).
`upsertResource` runs a plan too, and hands the codec its pre-read, so the plan
owns its preconditions: where the pre-read found no document the plan's first
write is create-if-absent, and a 412 surfaces as `PreconditionFailedError` under
the same masked-404 message as any other fresh insert by id; where it found one,
the first write is pinned to that document's `ETag`, and a 412 is the ordinary
lost-update signal. `decode` takes the same context, so a codec whose stored
form spans several resources can read the remainder. The sync `DocCipher`
forwards a context when its caller passes one (`collection.codecContext()`), and
reads chunks through it only when it was built with the collection's `spaceUrl`,
which gives its codec a route to the chunk resources. The EDV doc cipher also
takes a `chunkSource` in place of a context: a function that serves each chunk
from bytes the caller already holds, such as an archive's chunk files. It needs
no `spaceUrl` and issues no request. A caller that supplies neither fails loudly
on a chunked document rather than decoding it to a stub.

A `ReadableStream<Uint8Array>` payload has no single-request form. Its size is
unknown until it is read. The identity codec refuses it with `ValidationError`
(in `prepareBody`). A plaintext resource has no chunked representation, and a
signed request carries a `Digest` of its whole body. An encrypting codec answers
a stream with a `ChunkedWrite` plan whatever its length, so a stream takes the
same insert and write-by-id rules as an over-threshold blob.

`decodeStream` is the streaming counterpart of `decode`, behind
`Resource.getStream()`. It takes the same inputs and runs the same checks, but
resolves `{ stream, contentType? }`, where `contentType` is the plaintext
resource type. It is optional, so a third-party codec need not implement it. A
handle whose codec lacks it reads through `decode` and converts the value in
memory with `decodedStream` (`src/internal/content.ts`). The identity codec
hands back the response body. A JSON body the request layer already parsed is
re-serialized, so it is semantically identical but not guaranteed
byte-identical.

An `EncodedWrite` from the EDV codec carries the envelope twice: `body`, the
wire bytes, and `envelope`, the object form the codec already holds. `body` is a
memoizing getter, so only a consumer that actually sends the write pays the
serialization; the sync `DocCipher` reads `envelope` and leaves it unforced. The
getter is enumerable, so spreading or structured-cloning an encoded write still
yields the same bytes under the same key -- it just forces them.

The second: a codec that indexes what it stores carries per-collection state --
the persisted index schema -- which the resolver loads onto it before handing it
over. That is the optional `indexing` capability (`applySchema` / `schema` /
`buildQuery`, all EDV-type-free), present only for an encrypted collection whose
descriptor declares a blinding key. Consequences worth knowing:

- Resolving such a codec costs one extra read (the Collection `/meta` slot,
  whose encrypted `custom` holds the schema under `indexSchema`); a collection
  without a blinding key pays nothing. The decode of that `custom` is advisory:
  an envelope this reader cannot open leaves the schema empty and the snapshot
  absent instead of failing the resolution, so only the calls that want the
  annotations (`meta()`, and the search paths through the empty schema) see the
  refusal. `CodecHolder.resolve()` hands that read's decoded snapshot to the
  call that triggered resolution, so a first `meta()` or `declareIndex()` on a
  fresh handle reuses it instead of reading `/meta` again. Every other caller
  reads fresh, since the snapshot is a point in time and `get()` discards it.
- The schema is as fresh as the handle. `declareIndex` updates the persisted
  copy and this handle's codec together, and `CodecHolder.reset()` re-reads it.
  The sync `DocCipher` has no request layer, so there the schema is
  caller-supplied instead: `createEdvDocCipher` decodes the same stored `/meta`
  value from its `meta` input (or a later `applyMeta` call) and installs it
  through the same `indexing` capability.
- Writes emit blinded `indexed` entries alongside the JWE once the schema
  declares an attribute. The metadata seam (`encodeMeta`) stays deliberately
  un-blinded: that envelope is the PWS `/meta` value, a different slot the
  search endpoint never reads.
- `Collection.find()` blinds through the same capability and posts the
  `blinded-index` profile to the collection `/query` endpoint (the way
  `changes()` posts its own), then decodes each returned envelope back through
  `decode`.

What the server sees for an encrypted collection: opaque JWE envelopes for
content and for the name/tags metadata, opaque EDV resource ids, blinded index
tokens and blinded query terms, and the plaintext descriptor scaffolding
(`scheme`, `version`, epoch ids, blinding-key id, `sequence`, ETags).

## The EDV layer

Two integration levels share `src/edv/`:

- **`EdvCodec`** (pass-through encryption): plugs into the codec seam so the
  normal `Collection`/`Resource` API transparently encrypts. Ids are minted by
  the codec (`random`, or `content`-derived for immutable content-addressed
  documents). A binary `add()` over `maxBlobBytes`, or any `ReadableStream`
  payload, is routed to the chunked path: the codec returns a plan that drives
  `EdvClientCore.insert({ doc, stream, transport })` over a `PwsTransport`, and
  so is a `put()` of one, which drives `update({ doc, stream, transport })`
  instead where the pre-read found a document. The transport is then seeded with
  that document's `ETag` (its `baseline`), so the core's first document write is
  pinned to the pre-read like the inline path's single write. The codec does not
  construct that transport: a `CodecTransportFactory` is injected by whichever
  build knows where the Collection lives. A codec built without one (the
  local-replica doc cipher) refuses the chunked write, and reads a chunked
  document only from a caller's `chunkSource`. The factory over PWS is
  `pwsTransportFactory` in `src/edv/transportFactory.ts`, which is the only
  module that calls `new PwsTransport(...)`. A blob is routed on its size alone
  and passed on as a stream, so an over-threshold `Blob` is never buffered whole
  by the codec; an over-threshold `Uint8Array` is copied once, since the chunks
  are encrypted across one round-trip each and the caller may reuse its buffer
  meanwhile. A `ReadableStream` has no size, so it is routed to the chunked path
  unconditionally and handed on unread. A failed chunked write cancels the
  caller's stream (the EDV core does so when a chunk write throws). Reads
  reverse it through `EdvClientCore.getStream` (in `#chunkedStream`), trusting
  only AEAD-authenticated inputs sealed in the JWE payload: the `meta.encoding`
  discriminator that says the document is chunked, the chunk count, and the
  bound resource id the chunks are addressed by (never the envelope's cleartext
  `id`). The read runs on a local `Transport` subclass that serves only
  `getChunk`, from the network or from a `chunkSource`, and refuses with
  `EncryptionError` a chunk whose protected-header `pws` binding differs from
  the envelope's. A missing chunk surfaces as the typed `NotFoundError` from
  either source, so the decrypt stream errors with the same classes as every
  other read on the handle. The writer seals the same binding into every chunk,
  so a genuine chunk of another resource or another epoch is caught on either
  path. `maxBlobBytes` is therefore a routing threshold, not a cap. `decode`
  buffers that decrypt stream into a `Blob`. `decodeStream` returns it
  unbuffered, so chunks are fetched and decrypted as the caller reads, and a
  missing or tampered chunk errors the stream rather than the call. The two
  share the envelope opening and binding checks (`#openStored`). The write is
  two-phase, so a failure partway would leave a pending stub: a create
  best-effort deletes it (the delete takes its chunks with it) and rethrows,
  while a replace leaves it standing where the document it overwrote stood,
  since deleting it would turn a torn update into a missing resource. A 507
  stays a `QuotaExceededError`, and any other failure becomes an
  `EncryptionError`, with the original failure as `cause` in both cases. A stub
  that outlives its write is recognized by the EDV doc cipher's `isPendingStub`.
  Content-addressed collections are the exception: a chunked write stores the
  document twice, so no single ciphertext derives its id, and the write is
  refused.

  A `put()` over a document whose bytes live in chunk resources is a plan
  whatever its payload. Only the sealed `meta.encoding` says the document is
  chunked, so the update path opens the pre-read envelope (decrypts it and
  verifies its binding, as a read would) when the envelope carries the cleartext
  `stream` member a chunked write leaves, and takes an envelope without one as
  inline, unopened. That cue is server-controlled, but nothing rests on it: a
  server that strips it can only leave the prior chunks stranded (removed with
  the resource), and one that adds it costs the write a decrypt that finds an
  inline encoding. An inline payload is sealed as usual and written through the
  same transport, pinned to the pre-read; a chunked one goes through the core's
  `update`, whose chunks overwrite the prior ones index by index. Once the new
  document is stored, the plan reaps the prior chunks it does not cover
  (`#reapChunks`): it lists the `/{id}/chunks/` container through the
  transport's `listChunks` and deletes, with `deleteChunk`, every chunk at or
  past the new count (all of them under an inline document). The listing, not
  the prior envelope's sealed count, says what is stored, so a pending stub's
  chunks are reaped the same way. Each delete is pinned to the chunk `etag` the
  listing reports, where the server lists one, so a chunk a later writer has
  stored at that index since is left to it; that 412, and a chunk already gone,
  are not failures, and the deletes run a few at a time. A listing that finds no
  resource means another client deleted it, chunks and all, so there is nothing
  to reap. The reap runs after the document write because the document's
  conditional write is what proves no other writer intervened; the new
  document's sealed state already makes the stale chunks unreachable, so a reap
  that fails loses no data and is reported as `EncryptionError` naming what is
  still stored, which a `delete()` of the resource removes. An update over an
  inline document lists nothing.

- **`PwsTransport`** (EDV-native): an `@interop/edv-client` `Transport` that
  maps EDV document operations onto PWS resource CRUD ("vault per collection",
  EDV doc id is the PWS resource id), including blinded-index `find` and chunked
  streams. The EDV core owns the write sequence and discards the responses, so
  the transport surfaces the outcome of its last document write
  (`lastDocumentWrite`: the id and the server's `ETag`) and offers a non-EDV
  `deleteDocument` -- the two things a driver needs to report a write's
  validator and to undo a half-finished one.

Multi-recipient sharing uses **key epochs** (`epochCrypto`/`epochKeys`/
`recipients`): an epoch is a fresh X25519 key whose secret is wrapped to each
reader's key-agreement key (`ECDH-ES+A256KW`) on the descriptor. Access has two
orthogonal axes: _pull_ (zcap, server-enforced, immediate) and _read_ (epoch-key
possession, client-side, prospective -- rotation never claws back already-held
keys or fetched ciphertext). A reader named in older epochs and not in
`currentEpoch` keeps reading those epochs and does not encrypt.
`resolveEpochKeys` gives it no write key (`writeKey` is `null`), and its codec
refuses every write that encrypts with `NotCurrentRecipientError` before any
request is sent. That covers resource content writes, resource and collection
metadata writes, `declareIndex` / `declareIndexes`, a scheme-changing
`configure({ encryption })` and the doc cipher's `encrypt` / `encryptUpdate`.
The refusal lives in one place: `assertWritable` on the codec seam, called from
the handle's write-codec resolution (`CodecHolder.getWritable`, or
`CodecHolder.resolve({ forWrite: true })` where the write reuses the
resolution's metadata snapshot). It runs ahead of any request, including the
metadata read behind `setName`, `setTags` and `declareIndexes`. The reader is
not handed the current epoch's public key, since it could not read back what it
sealed. Writes that seal nothing are not refused: `delete`, a plaintext
`configure({ name })`, `setPolicy` and `putHistoryLog`. The capability alone
governs those, so revoking the removed reader's capability is still what stops
them. The encrypt-only build is a separate role and is unaffected. Recovery is
not sticky. A refusal drops the handle's memoized codec, so its next operation
re-reads the descriptor, and a reader re-added with `addRecipient` writes again
through the same handle. A cipher from `createEdvDocCipher` is bound to the
descriptor it was built from and must be rebuilt. A cipher from
`createRefreshingEdvDocCipher` re-acquires the descriptor and retries once per
instance on a refused `encrypt` / `encryptUpdate`, apart from its one
unknown-epoch read refresh. If the reader is still removed, the error propagates
with no further descriptor reads. `removeRecipient` does both halves because
doing only one is a footgun (the pull half is the default zcap revocation, or a
caller-supplied `pull` action for descriptors whose access lives elsewhere). A
rotation (`removeRecipient` / `replaceRecipient`) takes a required
`resolveRecipientKey` and wraps the fresh epoch only to keys it vouches for. The
roster is server-read, so a kid it names is not evidence of a reader.
`trustRosterDidKeys` opts in to trusting every `did:key` kid in it. Two
crypto-free predicates over a descriptor ship beside that machinery
(`epochRoster.ts`), so a consumer holding descriptors can ask about them without
pulling in the epoch crypto: `hasKeyEpochs` is the usable-roster test (a
descriptor with a string `currentEpoch` and a non-empty `epochs` list), and
`epochRostersEqual` compares the spec's epoch configuration, the value a client
pins: equal `scheme`, `version`, and `currentEpoch`, plus the same epoch ids in
the same order. An absent `version` compares as `EDV_SCHEME_VERSION`. The
comparator deliberately ignores the recipients wrapped inside each epoch and the
`hmac` member. Adding or removing a reader leaves every epoch id and the write
epoch alone, so a cipher opened from the older descriptor stays valid. A
rotation or a `scheme` or `version` move reads as a change.

Descriptor acquisition and the unknown-epoch refresh (`acquire.ts`,
`refresh.ts`, `refreshingDocCipher.ts`) are the read side of that roster: which
epoch a collection encrypts under, and when a reader asks again. Every consumer
running an encrypted collection must share one rule, since a drift between two
replicas fails as a resource one of them cannot decrypt rather than loudly. The
two seams are narrow on purpose: an `EncryptionDescriptorSource` is one signed
read of the Collection Metadata object (`pwsDescriptorSource` over a
`PwsClient`, or a consumer's own reader over a governed log), and an
`EncryptionDescriptorCache` is a client-local get/put the host has scoped to one
Space. `acquireDescriptor` fetches, caches a success, and falls back to the
cached copy whenever the fetch yields no descriptor -- thrown or empty, since
PWS masks an unauthorized read as an absent one -- so `undefined` means nothing
anywhere describes the collection's encryption, and a caller that declared it
encrypted refuses fail-closed. A resource-log refusal from a governed source is
a security signal, not an outage: `@interop/vh-resource-log`'s
`isResourceLogRefusal` rethrows it past a warm cache, with the continuity
`rollback` as the one carve-out. A served descriptor that carries `history` is a
non-authoritative projection of its governing log, so acquisition adopts one
only from a source that declares `verifiesHistory: true` and refuses it
otherwise with `UnverifiedDescriptorError`, before the cache. A hostile host can
strip `history` instead, and the result looks like a point-state descriptor. The
`requireGoverned` option closes this gap. With it set, a source that does not
declare `verifiesHistory` is refused with `UnverifiedDescriptorError` before it
is asked. A verifying source's descriptor is adopted and cached with or without
`history`. A verified log head is the governed descriptor by construction, and
`history` is a member of the server's projection only, so its presence is not
what the policy checks. The cache paths (no source, a fetch that threw, an empty
description) serve the cache as before. So a cache entry written through a plain
source while the policy was off is served there until the first verified fetch
overwrites it. An epoch rotation emits no Resource entry in the change feed,
only a `collection-metadata` or `log` entry the sync port skips, so a cipher
built from a cached descriptor can meet envelopes under an unseen epoch; the
remedy is one re-read plus a cipher rebuild plus one retry, guarded to once per
collection per session so a genuinely foreign envelope cannot drive a refetch
loop. `DescriptorRefreshPolicy` is that guard for a host that scans rows, and
`createRefreshingEdvDocCipher` binds `createEdvDocCipher` to both for a host
whose decrypt seam is the cipher itself. The two no-key signals are what the
policy dispatches on: only `UnknownEpochError` drives a refresh, and
`KeyUnwrapError` propagates untouched, since re-reading the same descriptor
cannot produce a key the reader was never given. Their `err.name` matchers,
`isUnknownEpochError`, `isKeyUnwrapError` and `isNotCurrentRecipientError`, live
in `sync/predicates.ts` beside the other injected-seam signals, as does
`isIntegrityError` for a body that fails verification against its resource id.

A write that declares or changes the `encryption` descriptor re-seals the
Collection `/meta` envelope in the same body: the server validates `custom`
against the INCOMING descriptor, so a stored plaintext envelope cannot travel
beside a newly declared one (422, `encryption-scheme-mismatch`), and the spec
states the same rule. The re-seal opens `custom` under the stored descriptor's
codec and seals it under the incoming one, stamping the new epoch; a client that
can build neither codec drops `custom` rather than sending it as it stands. A
write that leaves the scheme alone -- an epoch rotation, the recipient CAS --
carries the envelope and its stamp forward untouched.

Descriptor mutations go through a CAS loop (read descriptor + validator, mutate,
conditional write, bounded retries) over the **descriptor-store seam**
(`descriptorStore.ts`): the Collection Metadata adapter (`describeWithEtag` /
`replaceDescription({ ifMatch })`, server-enforced descriptor invariants), the
plain-JSON-Resource adapter (`getWithEtag` / `put({ ifMatch })`, first
descriptor created with `If-None-Match: *`; integrity rests on client-side epoch
pinning plus the hosting profile's governance -- for a log-governed descriptor,
the Resource Log Profile's verified entry proofs and chain-head pin; the epoch
pin covers neither the recipients inside an epoch nor the `hmac` member, which
only the log form authenticates), or the log-governed adapters
(`logGovernedDescriptorStore.ts`). The generic one,
`logGovernedDescriptorStore`, sits over any `ResourceLogStore`: reads resolve to
the log's verified head state, `replace` / `create` are signed appends
(verified-head build, the library's pre-write pass, compare-and-swap with the
conflict translated to the port's `PreconditionFailedError`, read-back and pin),
and `seal()` is the library's sealing sweep over the log this instance last
verified; wallet-core's user key roster store wraps it. The instance keeps the
log it last verified and the controller view it verified it under. Every later
read on it (`read()`, the replace read-back, the seal hint) resumes the
library's verification from that head, so only the entries added since are
verified. The library falls back to a full pass when the served log does not
extend the held one or the resolved controller view does not carry its head
version at the same index. The seal hint and the replace pre-write pass index
that head version into the resolved view directly, so both are withheld unless
the held view is a prefix of the resolved one; a replace reports the mismatch as
the port's 412. The pointer-following one,
`logGovernedCollectionDescriptorStore`, reads the Collection Metadata object and
dispatches on its `encryption` member: no `history` is the plain adapter's
behavior; `history` present means the served descriptor is a projection of the
Collection's `/meta/log` history log, and the read refuses a `history.method`
other than the profile's format identifier or a `history.resource` other than
`collection.historyLogUrl` before any fetch, then verifies the log through
`@interop/vh-resource-log` (`readResourceLog` under a caller-supplied controller
port and pin store, wrapped by `readGovernedEpochConfiguration`, which also
refuses a head whose `state.type` is not `PwsEpochConfiguration`; the store's
writes apply the same rule) and refuses a projection that does not JCS-equal the
verified head's `state` after stripping `history`. The Collection Metadata
object and the log are two reads, so a projection equal to an earlier entry's
state (a concurrent append landed between them) is the port's
`PreconditionFailedError` and the CAS loop rebases; only a projection matching
no entry is an integrity refusal. Writes on a governed Collection are the
generic store's appends (`toEpochConfigurationState` strips `history` and stamps
`type`), and `seal()` is forwarded to the generic store. The controller port is
injected: this package does no DID-method resolution. The hosting collection may
be plaintext or encrypted; an encrypted host must be created under an id the
codec mints. A `mutate` resolving `null` means "the store already reflects the
desired state" and ends the loop without a write; `initRecipients` uses it to
adopt the winner's descriptor after losing the first-create race, while still
refusing (`ValidationError`) a descriptor that already carried epochs on its
first read.

Tamper resistance: each write binds an AEAD-authenticated `pws` parameter
(scheme version, resource id, epoch) into the JWE protected header, verified on
decode (`IntegrityError` on envelope swap or epoch rollback). The resource-id
check needs the id the read addressed, passed as `decode`'s `expectedId`. A
content-derived envelope binds no resource id, so that check re-derives the id
from the ciphertext instead. Handle reads pass the id, and so does the sync
`DocCipher`, whose `decrypt` requires it. A `decode` called without an id skips
the check. The Collection `/meta` envelope belongs to no resource, so instead of
a resource id it binds the collection id (`pws.collection`, no Space scoping).
Each slot is thereby declared positively by the member set of its envelope:
`resource` marks a resource slot, `collection` the Collection `/meta` slot, and
a content-derived envelope binds neither. The decode side enforces that both
ways -- a resource-bound (or unmarked) envelope served into the `/meta` slot is
refused, as is a collection-bound envelope served into a resource's slot, and a
`pws.collection` naming a different collection is refused as one Collection's
metadata served as another's.

## The sync layer

`src/sync/` (the `./sync` subpath) is cross-replica synchronization support:
everything a wallet needs to replicate one Space + Collection over PWS. It is
deliberately **not** a sync engine -- it supplies the seams a change engine
plugs into:

- **`PwsSyncPort`** (`types.ts`) is the injected PWS-access seam: `query` (one
  page of the change feed), `putContent`/`deleteContent`/`putMeta` (conditional
  writes), and `get` (single-resource master-state re-read for the 412-conflict
  path). Every member is required, so the port type states exactly what
  `createPwsSyncPort` (`port.ts`, bound to one Space + Collection) implements
  and a consumer needs no cast or runtime probe at the seam; the feed page it
  returns types the stored bodies as `Json`.
- **`DocCipher`** (`types.ts`) is the per-collection encrypt/decrypt seam: it
  turns a JSON document into its stored body (minting the resource id) and back.
  `decrypt` takes the resource id the replica addressed and verifies the stored
  body against it, throwing `IntegrityError` on a mismatch. It also takes an
  optional request context for chunked envelopes, and resolves `Json | Blob`.
  The EDV doc cipher widens `decrypt` with a `chunkSource` in place of the
  context, and adds `isPendingStub`; the shared `DocCipher` keeps its shape.
  `createPlaintextDocCipher` is the crypto-free identity implementation for a
  plaintext content-addressed collection, and its `decrypt` recomputes the
  content id and compares it; `createEdvDocCipher` (`src/edv/docCipher.ts`, on
  the `./edv` subpath) is the encrypting one, wrapping the same EDV codec the
  handles use but pointed at a local replica. On a collection with a
  blinded-index key, the caller hands it the stored Collection `/meta` value
  (the `meta` build input, or `applyMeta` on the returned cipher when the
  replica's copy changes mid-session), so pushed envelopes carry the same
  blinded `indexed` entries as handle writes. `createEdvEncryptOnlyDocCipher`
  (same module) is the write-only counterpart built from the descriptor alone --
  no key-agreement secret; writes seal to the write epoch's public key
  reconstructed from the epoch id, and decrypt refuses with the typed
  `EncryptOnlyCipherError` -- for a writer holding only a recipient's public
  half.

The port's defining property: **it moves stored bodies verbatim and never
touches keys**. Writes and single-resource reads ride the raw signed
`pws.request()` escape hatch, bypassing the codec seam entirely -- the change
feed already ships opaque stored bodies (plaintext or EDV envelope), and push
must write those same bytes back unchanged; running them through
`resource.put()` would re-encrypt an already-encrypted envelope. Encrypt and
decrypt therefore happen above the port, at the engine's `DocCipher`, which is
what reconciles plaintext, single-recipient, and multi-recipient (key-epoch)
collections behind one interface. The pull path rides `Collection.changes()`
(the signed `POST .../query`, profile `changes`), which likewise never resolves
the codec. The read-only `GET .../query?profile=changes` form carries the same
parameters in the query string. It exists for a capability without `POST` (a
read-only `GET` grant, the share grant a subscription agent holds), which the
`POST` form refuses, so `changes()` derives the form from the bound capability's
`allowedAction` (`GET` when it is stated and excludes `POST`); `method`
overrides it, and `resourceChanges()` forwards it. The port binds no such
capability and sends `POST`.

The wire model is shared, not local: `SyncCheckpoint`, `WireDoc`, and the feed
page derive from `@interop/storage-core`'s `ChangesCheckpoint` /
`ResourceChangeDocument` / `ChangesPage`. The raw feed `Collection.changes()`
returns carries every record kind of a Collection, discriminated on `kind`: a
`resource` (any content type, with `data` inline for a live JSON Resource only),
and the Collection's own `collection-metadata` and `log`, named by URL. Every
kind marks a tombstone with `deleted`. `Collection.resourceChanges()` is the one
page walk over that feed: it keeps the `resource` entries of every content type,
drops the rest (a kind it does not know included), and fails on a server that
repeats a checkpoint or that keeps advancing one past the walk's page bound
(10,000 pages by default, the listing bound). `Collection.documents()` and the
port's `query` both build on it, so both share those termination guarantees. The
port moves JSON documents, so `query` further keeps only the entries with a JSON
content type and renames `deleted` to `_deleted`, the member its replication
consumers read. A page whose entries the port skips entirely is not returned
empty, since a pull loop reads an empty page as caught up and would never store
the checkpoint past them. The port reads on from that page's checkpoint instead,
until it has a document or the feed ends. A checkpoint is an opaque string the
server issues, scoped to that server and Collection. The client stores it,
compares it by equality only, and echoes it verbatim. Each feed document carries
its own `checkpoint`, and the page's equals its last document's. A server
refuses a checkpoint it did not issue with `invalid-request-body` (400), and the
pull then restarts from the beginning. `WireDoc` and `MasterState` both carry an
optional `writerId`, the writer-attribution label from the Resource Metadata
(present when the writer declared one, and on a tombstone the deleting request's
own label).

Conditional writes ride the server's opaque `ETag` uniformly for plaintext and
encrypted resources, so there is no plaintext-vs-encrypted fork. The validator
is a quoted string the client echoes verbatim as `ifMatch`. Each write returns a
`WriteAck` carrying the new `etag`, and a response whose `ETag` did not reach
the client acks none. The port reads no revision number out of a validator. When
the server answers the write with the Resource's server-managed members (`201`
on a create, `200` on an update or a `/meta` write), the ack also carries the
write's stamp, the `/meta` record's stamp under `meta` on a metadata write, and
`createdBy` on a create, so a replica learns the state the feed will echo
without waiting for the echo. The body is read only in the Resource Metadata
shape (`contentType` a string, `size` a number), each stamp is copied whole or
not at all, and a `204` acks the validator alone. Revisions are compared by the
write stamp: `updatedAt`, `updatedAtCounter` and `originId`, ordered as
`(ms, updatedAtCounter, originId)` with `ms` the epoch millisecond value of
`updatedAt`. `WireDoc` carries the stamp, with the `/meta` record's own stamp
nested as `meta`, and `MasterState` carries both when the server's `/meta`
object serves them. `createdBy` is the list of DIDs of the delegation chain the
Resource was created under, root end first and the invoker last, with the Space
controller left out. A root invocation lists the invoker alone. The port copies
it onto an ack, a feed document and a `MasterState` only as a non-empty array of
DIDs, and drops any other value. The handle reads (`describe()`, `meta()`,
`changes()`, `documents()`) apply the same check. Every feed document carries
its current `etag` and `metaEtag`, so a push loop pins its writes from feed
state alone. Two typed signals in `src/errors.ts` let a push loop catch exactly
what it can handle: `PwsSyncConflictError` (412, a subtype of
`PreconditionFailedError`) triggers re-read-and-reconcile, and
`PwsSyncNotFoundError` (404 on delete or on a `/meta` write, a subtype of
`NotFoundError`) marks an already-gone target: a settled outcome for a delete, a
delete race for a metadata write. A third, `PwsSyncCheckpointError` (400 at
`#/checkpoint`, a subtype of `ValidationError`), is raised by `query` when the
server did not issue the presented checkpoint, and tells a pull loop to restart
from the beginning. A fourth, `PwsSyncAuthError` (401, 403, or the masked 404),
is opt-in under `mapAuthErrors` and reports revoked access. The port's
`putContent` and `deleteContent` also stamp the `Key-Epoch` and `Writer-Id`
headers, so the server records which key epoch a body was encrypted under and
which writing agent produced the revision. Both headers are declare-or-clear: an
omitted value clears whatever was stored, so a caller that wants to keep a prior
`writerId` must resend it on every content write. `putMeta` carries no
`writerId`: the label is a property of the content record alone, and a metadata
write leaves it untouched. `writerId` is advisory attribution only -- a replica
uses it to recognize its own writes echoed back. It is not part of the stamp
order, and it is never an input to an authorization decision.

Bypassing the codec is not bypassing the error mapper. Every failure the port
catches goes through `mapError` first, so its signals carry the server's
`problem+json` fields (`type`, `title`, `details`, `requestUrl`) and a `cause`,
and a status the port has no signal of its own for -- a 500, a 507
quota-exceeded -- still leaves this subpath as a typed `PwsError`.

`./sync` also exports the predicates that CLASSIFY those signals:
`isSyncConflictError`, `isSyncNotFoundError`, `isSyncCheckpointError`,
`isSyncAuthError`, and `isUnknownEpochError` (`predicates.ts`). They match on
`err.name` and never with `instanceof`, because each error is raised inside a
seam the consuming app injects, and that seam can resolve to a second copy of
this package (`decisions/0001-cross-package-errors-match-by-name.md`). Reading a
property off the matched value, `status` on an auth error for the masked 404, is
the intended shape. Consumers inside one resolved copy may still catch the
classes. The closed status vocabulary a driver reports one feed's state through,
`SyncStatus` (`'idle' | 'syncing' | 'synced' | 'error'`), is exported here as
its one owner. The RxDB replication driver (`@interop/pws-sync`) is the
downstream consumer of all of this, through the port seam; it lives outside this
package and this package never depends on it.

Convergent identifiers make replicas agree without coordination (`cid.ts`): a
content id is `base64url(SHA-256(utf8(JCS-canonicalized JSON)))`, unpadded, so
the same logical document mints the same resource id on every replica;
`deriveSpaceId` derives the Space id the same way from the controller DID.
Hashing is synchronous pure-JS (`@noble/hashes`), byte-identical across Node,
the browser, and React Native. The exact hashed bytes are the canonical JSON
string itself -- that is the contract replicas must share for ids to converge.

The `DocCipher` id model follows the collection's mutability: a
content-addressed collection (`idDerivation: 'content'`, or plaintext) is
insert-only -- a changed document is a different id, so `encryptUpdate` is
omitted or throws; a mutable head-document collection uses `'random'` ids and
`encryptUpdate`, which re-encrypts in place under the existing id while
advancing the envelope `sequence`. The EDV cipher's `encrypt` also takes an
`id`, which seals a new document at a resource id the caller derived (a keyed
id, say) with no prior envelope. Decrypt routing is owned by the EDV codec
itself (one codec per collection, for the handle and sync paths alike): it
matches the envelope's JWE recipient `kid`s against the reader's candidate keys
-- the per-epoch keys resolved from the descriptor, or the key-agreement key on
a single-key collection. An envelope naming only recipients no candidate matches
fails fast, and which error it raises depends on whether the descriptor lists
the named epoch. An epoch the descriptor does not list at all throws
`UnknownEpochError`, the signal that the cached Collection Metadata object is
stale (epoch rotation emits no Resource entry in the change feed) and the codec
must be rebuilt from a re-read descriptor. An epoch the descriptor lists but
wraps only to other recipients throws `KeyUnwrapError`: the descriptor is
current and this reader is simply not a recipient of that epoch (it never was,
or it was removed and the epoch rotated), so a refresh cannot help. A third
outcome is not a membership decision at all. A recipient entry whose `kid` is
this reader's own key id, but whose wrapped epoch key fails its AES-KW integrity
check, throws `IntegrityError` from the unwrap itself (eagerly for the write
epoch, on first decrypt for a lazily-unwrapped read epoch), and every caller
lets it propagate: it is the key-wrap counterpart of a content envelope whose
AEAD tag fails for a key that matched, and reporting it as "not a recipient"
would hide a tamper signal. A lazy read key remembers that failure, unlike a
transient one, since the entry it checked is part of the descriptor the codec
was built from; every later decrypt under that epoch raises the same
`IntegrityError` without repeating the ECDH and key unwrap. A malformed entry
(no usable `epk`, a non-base64url `encrypted_key`) stays a `KeyUnwrapError`,
since nothing in it authenticates one way or the other.

`ensureSpaceAndCollection` (`provisioning.ts`) is the idempotent setup step:
create the Space and the collection when absent, each through the guarded create
(`replaceDescription` under `ifNoneMatch`, so a rival create wins at the server
and is re-read rather than replaced), declaring the `{ scheme: 'edv' }`
encryption descriptor or none for plaintext, then optionally grant world read. A
lost race is detected by the re-read, not by the failure's status: a rival that
already installed key epochs makes the server answer the loser with the
descriptor rules' 400 or 409 rather than the precondition's 412. Re-running it
against an existing account in the same mode is a no-op. Its third mode,
`encryption: 'governed'`, creates the collection with no `encryption` member and
writes nothing to an existing one: that member is the server's to derive from
the collection's history log, and the caller declares the governance afterwards
through the log's guarded create. The `encryption` member is creation-only on
the server, so a standing collection keeps the mode it was created in. One
comparison of the requested mode with the served member refuses every other
request with `ValidationError`. `'edv'` needs a client-written descriptor (no
`history` member), `'governed'` accepts a governed or a descriptor-less
collection, and `'plaintext'` accepts only a descriptor-less one. A
descriptor-less collection is either plaintext or a governed one whose log is
not created yet, and the two read the same, so the `'edv'` refusal names both
ways forward: a `'governed'` call, or a new collection with the resources copied
into it. Over a collection that stood at the first read the refusal sends
nothing. Over a rival that won the create race, the guarded create has already
been sent by the time the rival is compared. It resolves `{ created }`, taken
from the guarded create itself: `true` only when this call's create made the
collection. A lost race that adopts the rival's collection resolves `false`, so
a caller deciding whether the collection is its own reads this rather than an
earlier describe.

## Concurrency

No locks; safety is optimistic (ETag/CAS) throughout
(`internal/conditional.ts`):

- The server's per-resource version is the ETag; writes send `If-Match` /
  `If-None-Match: *`; 412 maps to `PreconditionFailedError`.
- Each metadata slot has its own validator, independent of every content
  version: the Resource `/meta` object has its own `ETag`, and so does the
  Collection `/meta` object. The Collection's `ETag` covers the whole Collection
  Metadata object, so one validator advances on a configuration write
  (`configure`, `replaceDescription`) and on an annotation write (`setMeta`,
  `setName`, `setTags`) alike -- there is no second, independent validator for
  the configuration members. `Collection.setMeta` and the read-then-CAS
  `setName`/`setTags` sugar pin against that one etag.
- Every Collection Metadata write runs through one compose step
  (`Collection.#writeStored`): the write body is built from the stored object
  the write is pinned to, so a merge is never applied over a version it did not
  observe and a rebase re-composes rather than re-sending. The baseline is the
  read the handle (or the caller) most recently made, when that read carries the
  validator; otherwise the compose step reads. The compose is a DENYLIST over
  the stored object -- the server-managed members and the members this write
  states itself are dropped, everything else travels -- so a member this client
  does not model survives a write it is not about.
- `Space.configure` merges the same way: its body is built from the Space
  Metadata read it is pinned to, and a lost race re-reads and re-merges. Both
  containers share one loop, `composeAndSwap` in `internal/cas.ts`, which runs
  on the generic `compareAndSwap` retry loop. A backend that serves no validator
  gets an unconditional write. That is the loop's `allowUnconditional` opt-out,
  which the handles' `setName` / `setTags` also take. Every other
  `compareAndSwap` caller (the recipient primitives, `declareIndex`, the replica
  registration changes `pauseReplica` / `resumeReplica` /
  `replaceReplicaCapability`) is refused with `NotSupportedError` when its read
  returns no validator.
- Both `configure` methods answer with `{ description, etag }`: the description
  the last attempt wrote, and that write's validator. A caller that configures a
  container and then writes it again under a compare-and-swap therefore has its
  baseline without a re-read. A create takes the description from the server's
  answer, which is the authority on the members the server settles (a Space's
  `type`); an update answers with no body, so the description is the composed
  merge. The two `replaceDescription` methods answer in the same shape, except
  that `Space`'s `description` is absent on an update rather than falling back
  to the body, since that PUT is a server-side merge and the body is not
  necessarily the new state.
- `declareIndex` reconciles against the persisted index schema with the same
  metadata ETag: read, merge, conditional write, bounded retry on 412, so two
  clients declaring different attributes at once do not erase each other.
- The EDV codec sets `conditionalWrites = true`, making the sequence check
  enforced automatically: updates pin `If-Match` to the pre-read ETag, fresh
  inserts guard with `If-None-Match: *`. A caller that named its own baseline
  (`put({ ifMatch })`) keeps it, so a compare-and-swap loop behaves the same on
  an encrypted collection as on a plaintext one.
- `CodecHolder` memoizes the in-flight codec promise (concurrent callers share
  one round trip) and is `reset()` when `configure` or `replaceDescription`
  changes the encryption descriptor.

## Conditional writes

Conditional writes are a baseline PWS server requirement: every resource read
serves a strong `ETag`, and a server honors `If-Match` and `If-None-Match: *` on
every write. The client therefore sends a precondition as given and lets the
server answer it, with no capability probe of its own. Server-wide affordances
(`changes-query`, and the PWS-EC profile's own tokens once that profile
registers a version entry) live in the service description, read through
`client.service().hasFeature({ spec, feature })`; `internal/service.ts` parses
it. Serving the chunk endpoints and the blinded-index query profile is a
conformance requirement of the profiles that define them, so neither carries a
client-side gate -- a server that does not implement one answers `501`.

One refusal survives, in `internal/conditional.ts`:
`unenforcedPreconditionError` builds the `NotSupportedError` a guarded write
raises when the read it is pinned to returned no `ETag` at all, so the write
would go out unconditionally. That is a transport or deployment problem rather
than a server declining to version -- most often a browser client whose CORS
configuration does not expose `ETag` to script. It is raised by `compareAndSwap`
(`internal/cas.ts`) before the replace, and directly by the log stores.

`compareAndSwap` is therefore always conditional over a stored value:
`composeAndSwap` (the Collection and Space Metadata writes) and `patchCustom`
(`setName` / `setTags`) pin every attempt to the validator of the read they
composed against, and rebase on a `412`. The create from nothing is guarded too:
a `composeAndSwap` baseline that reads as absent (`null`) takes the loop's
create path, a `PUT` with `If-None-Match: *`, so an object that exists but was
unreadable (a masked 404) fails the precondition instead of being overwritten.
That is what `configure({ force })` and `space.createCollection()` do.
`patchCustom` has no such path -- it refuses with `NotFoundError` when the
metadata cannot be read at all, so a masked 404 cannot turn a rename into a
create.

## Invariants worth knowing before you change things

1. **Fail closed on masked 404.** Any operation that must know current state
   (descriptor discovery, configure merges, conditional inserts, recipient CAS,
   every annotation write) refuses to proceed when the Metadata object is
   unreadable -- an annotation write with `NotFoundError`, since a
   full-replacement `PUT` over an unreadable object creates a configuration-less
   Collection. An encryption-capable client does not silently downgrade to
   plaintext. The one write that may proceed from nothing is the guarded create
   (`ifNoneMatch: true`), which states its own absence and therefore takes its
   codec from what it writes rather than from stored state.
2. **Trailing-slash discipline is a security invariant.** A trailing slash marks
   a container URL in canonical form (the Space URL, `{spaceUrl}{c}/`, and the
   advertised Spaces Repository URL); everything else has none, and no two URLs
   differ only by a trailing slash. The zcap `invocationTarget` derives from the
   request URL and must byte-match the server's per-operation `allowedTarget`,
   so the bare (slash-less) form of a container URL is never emitted or followed
   -- it only 308-redirects, and a redirect would have to be signed again
   (`internal/paths.ts`).
3. **Reserved path segments are guarded in three places** (handle constructors,
   path builders, path parsing) so e.g. `collection('policy')` can never alias
   the space policy endpoint.
4. **zcap action equals HTTP method, with `HEAD` signed as `GET`.** Never switch
   to ezcap's default `read`/`write` actions. `HEAD` is not an action of its
   own.
5. **Grants from a handle are rooted at the Space** so they are revocable at
   `{spaceUrl}zcaps/revocations/:capId`. A bare `pws.grant` with no `capability`
   and no `spaceUrl` roots at the target's own root capability and is not
   Space-revocable. `GrantOptions.spaceUrl` roots it at the Space; the root
   capability there is built in object form because string root-cap ids break on
   `http://localhost` (`internal/rootCapability.ts`, which also owns the id
   grammar and `spaceUrlOf`; the submission itself is `internal/revoke.ts`). A
   Space handle built with `didUrl` roots in the DID URL form instead
   (`didUrlRooted` in `internal/grant.ts`). The chain roots in
   `urn:zcap:root:<encoded didUrl>`, and the link targets `didUrl` plus the
   handle's path. `didUrl` is checked once, by the Space constructor, and passed
   down to the Collection and Resource handles. Three checks run before signing,
   in this order. The Space's server must list `did-url-targets`, `didUrl` must
   dereference to exactly the Space URL, and the link's DID URL must dereference
   to the https URL the grant asked for. A parent capability wins, so `didUrl`
   does not apply to a re-delegation. Under a DID-form parent,
   `didUrlAttenuated` translates an https target to the parent's DID URL plus
   the path beneath what the parent dereferences to. It delegates a DID URL
   target as given. It then checks the result by dereferencing, so the link is
   never https under a DID-form parent. When the server lacks `did-url-targets`,
   the client throws `NotSupportedError`. It does not fall back to an https
   grant. The server asked is the one the Space is on, through the context's
   `serviceAt(url)`. That is `service()` for a URL on the client's own server. A
   URL elsewhere is discovered from the URL itself and memoized per URL, since a
   delegate may hold a grant on a Space at a server its client was not
   configured for. `PwsClient.revoke` dereferences a DID URL chain root first.
6. **`@interop/http-client` pre-consumes JSON bodies** into `.data`, which is
   why body handling funnels through `internal/content.ts` helpers and why
   `getText`/`getBytes` are not byte-exact for JSON content types.
7. **The wire model lives in `@interop/storage-core`** (description, listing,
   policy, backend, and problem types). Do not redefine wire types locally.
8. **No request is signed before service discovery selects a version.** The gate
   lives in `rawRequest`, the one place every signed request passes, and the
   Spaces Repository URL is checked against the service description. Do not add
   a signed path that bypasses `rawRequest`. Above a Space, only the three
   server-level builders form URLs, and only from a base server URL. A received
   Space URL is used as given and never checked against the base.
   `fromCapability` and `revoke` read the Space off the chain root. Do not add a
   function that rewrites a received Space URL to fit the base.
9. **The core entries stay off the encrypted-collection graph.** `.`, `./paths`,
   `./log`, and `./sync` reach neither `src/edv/` (beyond `edv/constants.ts`)
   nor the encrypted-collection packages; `test/node/import-graph.test.ts`
   enforces it (see "Subpaths, not packages" under Layering). `./log` is not
   crypto-free: its dependency, `@interop/vh-resource-log`, pulls
   `@interop/did-method-webvh` and `@noble/curves` -- the hashing and proof
   kernel only, with no DID resolution. `./paths` is further held off the
   transport graph. Its static closure evaluates no transport module and none of
   the HTTP packages. For that reason the root capability grammar lives in
   `internal/rootCapability.ts`, apart from the revocation submission in
   `internal/revoke.ts`. The same test enforces it. `./paths/layout` is held off
   every external package: its closure is `internal/layout.ts` and `errors.ts`,
   so the layout grammar stays in `internal/layout.ts` and `mapError`'s
   `ProblemTypes` table stays in `internal/mapError.ts`, not in `errors.ts`. The
   same test pins that closure.
10. **The transport-free edv entries stay off the transport graph.** Importing
    `./edv/core` or `./edv/cipher` evaluates no transport module and none of the
    HTTP packages. That holds for static edges. `createEdvDocCipher` loads
    `transportFactory.ts` through `import()` when the caller passes a
    `spaceUrl`, so a caller that names a Space does reach the transport, and a
    bundler that follows dynamic imports (Metro among them) still bundles it. A
    caller that only decrypts bytes it already holds passes no `spaceUrl` and
    evaluates none of it, and reads a chunked envelope through a `chunkSource`,
    whose only transport is the codec's in-memory chunk reader over bytes the
    caller holds. `./edv/cipher` additionally evaluates no
    `@interop/vh-resource-log` or `@interop/did-method-webvh` module, unlike
    `./edv/core`, which reaches both through `logGovernedDescriptorStore.ts`.
    `test/node/import-graph.test.ts` enforces both entries' static closures, and
    pins that gated `import()` as the only dynamic edge out of either. Both are
    walked over runtime edges only, since a type-only import is erased at build
    time. A new module under `src/edv/` that needs a server belongs behind
    `./edv`, in the modules `edv/index.ts` adds on top; one that needs the
    resource log belongs in `core.ts`'s own export list, not in `cipher.ts`.
11. **A server's `next` link is untrusted.** Following it sends the caller's
    signed invocation, and with no bound capability ezcap synthesizes a root
    zcap for whatever URL it is given. `walkPages` follows a `next` only within
    the first page's origin and base path, never with a username or password in
    it, and only up to a page-count bound (`internal/pagination.ts`). Do not add
    a listing walk that bypasses it.
12. **Every Collection Metadata `PUT` goes through `#writeStored`.** The path
    calls `#assertSpaceGrant` first. A delegated capability whose
    `invocationTarget` is not the handle's canonical Space URL, and is not a DID
    URL that dereferences to it, is refused with `SpaceGrantRequiredError`
    before the `PUT` is sent. The server admits the write only under a root
    invocation or a Space-targeted delegation, and answers anything narrower
    with the masked 404, which reads the same as an absent Collection. The
    pre-flight check names the cause. A handle with no capability, or a root
    capability, is not checked. Do not add a Collection Metadata writer that
    sends its own `PUT`.
13. **A grant with caveats is gated before it is signed.** `signGrant` in
    `internal/grant.ts` passes `GrantOptions.caveats` to ezcap's `caveats`
    delegate option. First, `requireCaveats` checks that `caveats` is an array,
    that each caveat is an object with a non-empty string `type`, and that the
    grant names a target, either its own or its parent's. It then reads the
    service description of the server that answers that target, through
    `serviceAt(url)`, and refuses with `CaveatNotSupportedError` unless the
    authorization profile entry has a `zcapCaveats` array that lists every
    caveat `type`. A server on a verifier older than the must-understand rule
    ignores `caveat`, so the grant would act there as an unrestricted one.
    Nothing is signed on refusal. After signing, the proof's `cryptosuite` must
    be `eddsa-jcs-2022`, because the legacy `Ed25519Signature2020` suite does
    not cover a caveat object. A caller-supplied `ZcapClient` that signs with
    another suite gets `NotSupportedError`, and the grant is withheld. So does
    one that returns a capability whose `caveat` lacks one of the caveats. A
    re-delegation beneath a caveated grant takes no option. The caveat on the
    parent binds every capability beneath it. Do not add a grant path that sets
    `caveat` without `requireCaveats`.

## Glossary

The repo's ubiquitous language: one canonical term per concept, used the same
way in code, tests, docs, and conversation. An `Avoid:` list names the synonyms
this repo does not use, so a reviewer or an agent can challenge a term that
drifts. The convention itself is canonical in isomorphic-lib-template's
ARCHITECTURE.md Glossary section. The protocol terms -- Space, Collection,
Resource, controller, zcap, root capability, invocation target -- are owned by
the [PWS spec](https://github.com/w3c-ccg/portable-web-spaces-spec)'s
Terminology section; entries below restate one only to say how this client uses
it, and otherwise cover the client-side concepts this file names.

- **Handle** -- a client-side object addressing one PWS node, constructed
  without network I/O. The kinds are `PwsClient` (the spaces repository),
  `Space`, `Collection`, and `Resource`, each creating the next (`src/*.ts`).
  See The handle model.
- **Space Metadata object** -- a Space's one "about it" document (`name`,
  `controller`, `type`, and the server-derived, read-only `replicas`), read and
  replaced at the Space's reserved `meta` segment (`spaceMeta`) rather than at
  the Space container URL. One object under one `ETag` validator. Avoid: Space
  Description (retired term; there is no separate description object).
- **Collection Metadata object** -- a Collection's one "about it" document: its
  configuration (`name`, `backend`, `encryption`, `generator`) together with the
  server-managed members (`createdAt`, `updatedAt`, `createdBy`, and the
  `created` write stamp) and the user-writable `custom`, read and replaced at
  the Collection's reserved `meta` segment (`collectionMeta`) rather than at the
  Collection container URL. One object under one `ETag` validator, which
  advances on a configuration write and on an annotation write alike. Avoid:
  Collection Description (retired term; the Description and the former `/meta`
  object are now the same object).
- **Replica registration** -- a Space controller's record, on one server, of a
  peer Space that server pulls from. It is a directed `fromSpace` to `toSpace`
  edge carrying a GET-only pull capability delegated to the server's DID.
  Managed at the Space's reserved `replicas` segment (`spaceReplicas`) through
  `Space.registerReplica` and its siblings, under the controller's capability or
  a delegated one rooted in the Space's root capability (a server that still
  treats the route as controller-only answers a delegated caller with the masked
  404). A `PUT` at the registration URL pauses and resumes its pull loop
  (`pausedAt`) and replaces its capability in place, the registration keeping
  its id and checkpoint. Per-server state: not replicated, not exported. Its
  runtime state is the separate replica status (`replicaStatus`). Avoid: sync
  peer, subscription, mirror.
- **`ClientContext`** -- the single
  `{ zcapClient, controllerDid, encryption?, service, serviceAt, dereferenceTarget, openedOn? }`
  record every handle shares by reference (`src/internal/request.ts`). It holds
  no base server URL. See The handle model.
- **DID URL target** -- a capability `invocationTarget` that is a `did:webvh`
  DID URL, such as `did:webvh:<scid>:alice.example/photos/cat.jpg`, rather than
  an https URL. The same DID URL may also be the `url` of `request()` or the
  argument of `fromDidUrl()`. A fragment is refused. Avoid: DID target, DID-form
  URL. See Layering.
- **Root DID URL** -- the `didUrl` option of `space()` and `spaceAt()`, and the
  `spaceDidUrl` option of `fromDidUrl()`: the DID URL of one Space, ending in
  `/`, with no selector and no fragment. A grant issued from that handle is
  rooted in it. Avoid: space DID, DID root. See Invariants, item 5.
- **Target dereferencer** -- the `dereferenceTarget` hook, typed
  `DereferenceTarget`: `({ invocationTarget }) => Promise<string>`, mapping a
  DID URL target to the https URL it names. The same name and shape as the hooks
  of `@interop/zcap` and `@interop/ezcap`. `createTargetDereferencer` in the
  `./did-url` entry builds the built-in one. Avoid: DID resolver (that resolves
  a DID document; this maps a target to a URL), target resolver.
- **Base server URL** -- the absolute `http(s)` URL, with a trailing slash and
  no query, fragment, or userinfo, under which the spec's Server Layout places
  the server-level endpoints. The client is built from it and exposes it as
  `pws.baseServerUrl`. Avoid: `serverUrl`, `baseUrl`, host, server root. See
  Service discovery.
- **Space URL** -- the absolute URL of one Space, in canonical form (trailing
  slash, lower-case host). Either `{base}space/{space_id}/` or received from the
  server (a create response's `Location`, a listing item, a linkset, a stored
  pointer, or a self-locating DID), and used as given. Every handle takes it as
  `spaceUrl`. A Space's `id` is the last segment of its URL, and is `undefined`
  at an origin root. Avoid: base URL, server root, space path. See Service
  discovery.
- **Single fixed Space** -- a server that is one Space with no id and no base
  server URL, such as a personal site whose Collections sit at its origin.
  Opened with `PwsClient.forSpace({ spaceUrl })`. Avoid: single-space server,
  root Space. See Service discovery.
- **Service URL** -- `{base}service`, the URL of the service description,
  derived from the base server URL by `serviceDescriptionUrl` and read with an
  unsigned `GET`. Avoid: server URL, `serverUrl`, `baseUrl`, host. See Service
  discovery.
- **Spaces URL** -- `{base}spaces/`, the Spaces Repository URL, derived from the
  base server URL by `spacesRepositoryUrl`. `createSpace` posts to it. Avoid:
  server URL, `serverUrl`, `baseUrl`, host. See Service discovery.
- **Service description** -- the server-wide JSON document naming the
  specification versions a server speaks and its server-level URLs, read from
  the service URL or found through the `rel="service"` link on the response to a
  `HEAD` of the Space URL of a single fixed Space. Owned by the PWS spec. Avoid:
  well-known document, server metadata. See Service discovery.
- **Service discovery** -- the client's memoized read of the service description
  and its choice of PWS version and authorization profile version
  (`src/internal/service.ts`, `pws.service()`), awaited before every signed
  request. Its result is a `ServiceInfo`. See Service discovery.
- **Bound capability** -- the delegated zcap carried on a handle and inherited
  by its children as the default for their requests. See The handle model.
- **zcap action** -- the action named in a zcap invocation, which in PWS is the
  HTTP method (`GET`, `POST`, `PUT`, `DELETE`), because PWS scopes capabilities
  by verb. A `HEAD` request names `GET`. Avoid: ezcap's `read` / `write`
  actions; `HEAD` as an action.
- **Caveat** -- an object with a string `type` in the `caveat` member of a
  capability. It restricts the capability that carries it, and binds every
  capability delegated beneath it. A server lists the types it enforces in
  `zcapCaveats` on its authorization profile entry. `OWN_RESOURCES_ONLY_CAVEAT`
  limits a grant to the Resources its delegate created. Owned by the PWS spec.
  Avoid: condition, restriction, constraint. See Invariants, item 13.
- **Codec seam** -- the interface-only boundary between core and any encryption
  implementation: `ResourceCodec` and `EncryptionProvider` in `src/codec.ts`.
  See The codec seam.
- **`ResourceCodec`** -- the per-collection transform a resource's content and
  metadata pass through: `encode` / `decode`, the optional `decodeStream`,
  `encodeMeta` / `decodeMeta`, and the `conditionalWrites` flag. See The codec
  seam.
- **Identity codec** -- the byte-exact pass-through `ResourceCodec` used for a
  plaintext collection (`src/internal/codec.ts`). See The codec seam.
- **`EncryptionProvider`** -- the keys-only injection point (`codecFor`) that
  supplies key material to a codec. It does not decide whether a collection is
  encrypted; the encryption descriptor does. Its optional `canRoute` owns the
  scheme's routability rule (whether a declared descriptor can be routed as it
  stands). See The codec seam.
- **`CodecHolder`** -- the per-`Collection` memoized codec resolution, shared
  with child handles and invalidated by `reset()` after any write that can
  change the encryption descriptor (a configuration write, a history-log write)
  and after `delete()`. See The handle model and Concurrency.
- **`ChunkedWrite` plan** -- what `encode` answers with instead of an
  `EncodedWrite` when a write cannot be one request (a blob over `maxBlobBytes`,
  any `ReadableStream`, or any payload replacing a chunked document): a resource
  id plus an `execute` method the insert path and the write-by-id path run over
  a `CodecRequestContext`. The plan owns its preconditions. See The codec seam.
- **Indexing capability** -- the optional per-codec state and methods
  (`applySchema` / `schema` / `buildQuery`) that let an encrypted collection
  carry a persisted index schema and blind its query terms. Present only where
  the descriptor declares a blinding key. See The codec seam.
- **Blinded index** -- the `indexed` entries written beside a JWE, and the
  blinded terms `Collection.find()` posts to the collection `/query` endpoint
  under the `blinded-index` profile. See The codec seam.
- **edv cipher entry** -- the `@interop/pws-client/edv/cipher` subpath
  (`src/edv/cipher.ts`), the log-free part of the encrypted surface's offline
  half: the codec, the doc ciphers, the key epochs, the recipient operations,
  `resourceDescriptorStore`, and the blinding keys, with no server and no
  resource log in the graph. `@interop/pws-client/edv/core` re-exports it and
  adds the log-governed descriptor stores. See The EDV layer and Layering.
- **edv core entry** -- the `@interop/pws-client/edv/core` subpath
  (`src/edv/core.ts`), the transport-free half of the encrypted surface: the edv
  cipher entry plus the log-governed descriptor stores, with no server in the
  graph. `@interop/pws-client/edv` re-exports it and adds the modules that talk
  to a server, `collectionDescriptorStore` among them. Avoid: core entry (that
  term names the four subpaths that never reach `src/edv/`; this is a different,
  encrypted-surface entry point). See The EDV layer and Layering.
- **`EdvCodec`** -- the encrypting `ResourceCodec` implementation
  (`src/edv/EdvCodec.ts`), reached through the `createEdvEncryption` factory
  (`src/edv/encryption.ts`). See The EDV layer.
- **`PwsTransport`** -- the EDV-native `@interop/edv-client` `Transport` that
  maps EDV document operations onto PWS resource CRUD, one vault per collection
  (`src/edv/`). See The EDV layer.
- **Key epoch** -- one generation of a collection's encryption key: a fresh
  X25519 key whose secret is wrapped to each reader on the descriptor. Rotation
  adds an epoch (`src/edv/epochCrypto.ts`, `epochKeys.ts`, `epochRoster.ts`).
  See The EDV layer.
- **Encryption descriptor** -- the plaintext scaffolding on the Collection
  Metadata object that declares whether and how a collection is encrypted
  (`scheme`, `version`, epoch ids, blinding-key id). It, not the client, is what
  says a collection is encrypted. See The codec seam and The EDV layer.
- **Descriptor-store seam** -- the read-validator/conditional-write pair the
  descriptor CAS loop runs over (`src/edv/descriptorStore.ts`), with two
  adapters: the Collection Metadata object and a plain JSON Resource. See The
  EDV layer.
- **Envelope binding** -- the AEAD-authenticated `pws` parameter in a JWE
  protected header (scheme version, plus `resource` or `collection`) that ties
  an envelope to the slot it belongs in, verified on decode. See The EDV layer.
- **`maxBlobBytes`** -- the payload size above which a binary `add()` is routed
  to the chunked path. A stream has no size and is routed there regardless.
  Avoid: blob size cap, size limit.
- **Chunk source** -- a caller-supplied function (`ChunkSource`) that serves a
  chunked document's chunks by `{ docId, chunkIndex }` from bytes the caller
  already holds, in place of a request context. Passed to the EDV doc cipher's
  `decrypt`. See The codec seam and The EDV layer.
- **Pending stub** -- the document a chunked write leaves when it stops between
  its first document write and its final update: its sealed stream state is
  still `{ pending: true }`, with no chunk count, so no read can open it.
  Recognized by the EDV doc cipher's `isPendingStub`, replaced (with its chunks
  reaped) by the next write at the id, and removed with its chunks by deleting
  the resource. Avoid: orphan, torn document. See The EDV layer.
- **Chunk reaping** -- the deletion, after a replacing write is stored, of the
  prior document's chunk resources the new document does not cover
  (`EdvCodec#reapChunks`, over `PwsTransport.listChunks` / `deleteChunk`).
  Avoid: garbage collection, orphan cleanup. See The EDV layer.
- **`PwsSyncPort`** -- the injected PWS-access seam for cross-replica
  synchronization (`src/sync/types.ts`, implemented by `createPwsSyncPort`): it
  moves stored bodies verbatim and never touches keys. Avoid: sync engine (the
  sync layer supplies seams and does not drive reconciliation). See The sync
  layer.
- **`DocCipher`** -- the per-collection encrypt/decrypt seam above the port
  (`src/sync/types.ts`), turning a JSON document into its stored body and back.
  Implementations: `createPlaintextDocCipher`, `createEdvDocCipher`,
  `createEdvEncryptOnlyDocCipher`. See The sync layer.
- **Sync error predicate** -- one of `isSyncConflictError`,
  `isSyncNotFoundError`, `isSyncCheckpointError`, `isSyncAuthError`,
  `isUnknownEpochError` (`src/sync/predicates.ts`): the cross-package way to
  recognize a sync signal, matching `err.name` rather than the class. Avoid:
  instanceof check. See The sync layer.
- **`SyncStatus`** -- the closed vocabulary a replication driver reports one
  feed's state through, `'idle' | 'syncing' | 'synced' | 'error'`
  (`src/sync/types.ts`). See The sync layer.
- **Content id** -- `base64url(SHA-256(utf8(JCS-canonicalized JSON)))`,
  unpadded, so the same logical document mints the same resource id on every
  replica (`src/sync/cid.ts`). See The sync layer.
- **Sync checkpoint** -- the change feed's resume position, an opaque string
  scoped to the issuing server and Collection and compared by equality only. See
  The sync layer.
- **Masked 404** -- a 404 that means "missing OR not visible to you", because
  PWS returns unauthorized as not-found. It is what the fail-closed rules exist
  to handle. See The 404-vs-null convention.

## Where to add what

| Change                            | Start in                                                                                                                 |
| --------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| New public API method             | The relevant handle class in `src/*.ts`                                                                                  |
| New server endpoint or path shape | `src/internal/paths.ts`, or `src/internal/layout.ts` above a Space (+ wire types upstream in `@interop/storage-core`)    |
| Request/transport behavior        | `src/internal/request.ts`                                                                                                |
| Supported spec versions           | `src/internal/service.ts` (`SUPPORTED_PWS_VERSIONS`, `SUPPORTED_AUTHZ_PROFILE_VERSIONS`, `SUPPORTED_COMPANION_VERSIONS`) |
| Write preconditions, ETags        | `src/internal/conditional.ts`, `src/internal/write.ts`                                                                   |
| Server affordance token           | `src/internal/service.ts` (an entry's `features`, read by `hasFeature({ spec, feature })`)                               |
| New error kind                    | `src/errors.ts` (the class), `src/internal/mapError.ts` (`ERROR_CLASS_BY_TYPE`), problem type upstream                   |
| Encryption format or key handling | `src/edv/` (never in core; keep the seam interface-only)                                                                 |
| Descriptor read or refresh policy | `src/edv/acquire.ts`, `src/edv/refresh.ts`, `src/edv/refreshingDocCipher.ts`                                             |
| Codec resolution policy           | `src/internal/codec.ts`                                                                                                  |
| Write payload kinds, content type | `src/internal/content.ts` (`resolvePayload`)                                                                             |
| Cross-replica sync behavior       | `src/sync/` (port stays verbatim/keyless; ciphers implement `DocCipher`)                                                 |
