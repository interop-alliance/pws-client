/*!
 * Copyright (c) 2026 Interop Alliance. All rights reserved.
 */
/**
 * Unit tests for service discovery: the `rel="service"` Link header parser,
 * version selection against fixture service descriptions, the two ways to
 * open a client (`baseServerUrl`, `PwsClient.forSpace`), the consistency
 * check of a description against the base, and `PwsClient.service()` with
 * the gate every signed request passes through. A stubbed global `fetch`
 * serves the discovery requests and a stub `ZcapClient` records signed ones,
 * so no server is involved.
 */
import { describe, it, expect, vi, afterEach } from 'vitest'

import type { HttpResponse } from '@interop/http-client'

import {
  AUTHZ_PROFILE_SPEC_ID,
  CLIENT_ANNEX_SPEC_ID,
  ENCRYPTED_COLLECTIONS_SPEC_ID,
  IncompatibleServerError,
  NotSupportedError,
  PWS_SPEC_ID,
  REPLICATION_SPEC_ID,
  WALLET_PROFILE_SPEC_ID,
  ValidationError,
  PwsClient,
  PwsServerError,
  readServiceDescription as readServiceDescriptionFromIndex
} from '../../src/index.js'
import type { ServiceDescription } from '../../src/index.js'
import {
  readServiceDescription,
  selectServiceVersion,
  serviceLinkTarget
} from '../../src/internal/service.js'
import type { RequestArgs } from '../helpers/stubClient.js'
import { jsonResponse, requestUrl } from '../helpers/stubClient.js'

const SPACES_URL = 'https://host.example/pws/spaces/'
const BASE_URL = 'https://host.example/pws/'
const SERVICE_URL = 'https://host.example/pws/service'
const ALICE_URL = 'https://alice.example/'
const ALICE_SERVICE_URL = 'https://alice.example/service'

/**
 * A service description in the shape of the spec's example: a v0.5 and a v0.4
 * entry for PWS, the authorization profile's entry, another specification,
 * and an `instance` disclosure.
 *
 * @returns {ServiceDescription}
 */
function exampleDescription(): ServiceDescription {
  return {
    url: SERVICE_URL,
    specs: {
      [PWS_SPEC_ID]: [
        {
          version: '0.5',
          url: 'https://w3c-ccg.github.io/portable-web-spaces-spec/v0.5/',
          spaces: 'https://host.example/pws/spaces/',
          features: ['listing', 'collection-management', 'future-token']
        },
        {
          version: '0.4',
          spaces: 'https://host.example/pws/spaces/',
          features: ['listing']
        }
      ],
      [AUTHZ_PROFILE_SPEC_ID]: [
        {
          version: '0.1',
          url: 'https://w3c-ccg.github.io/portable-web-spaces-spec/authz-profile/',
          signatureAlgorithms: ['EdDSA'],
          zcapCryptosuites: ['eddsa-jcs-2022'],
          features: ['did-url-targets']
        }
      ],
      'https://w3id.org/encrypted-collections': [{ version: '0.2' }]
    },
    instance: { name: 'web-spaces-server' }
  }
}

/**
 * A minimal service description: the given PWS entries, and the given
 * authorization profile entries (one v0.1 entry by default).
 *
 * @param options {object}
 * @param options.pws {unknown}   the value under the PWS identifier
 * @param [options.authz] {unknown}   the value under the authorization
 *   profile's identifier; `null` omits the key
 * @returns {object}
 */
function describing({
  pws,
  authz = [{ version: '0.1' }]
}: {
  pws: unknown
  authz?: unknown
}): { url: string; specs: Record<string, unknown> } {
  return {
    url: SERVICE_URL,
    specs: {
      [PWS_SPEC_ID]: pws,
      ...(authz !== null && { [AUTHZ_PROFILE_SPEC_ID]: authz })
    }
  }
}

describe('serviceLinkTarget', () => {
  it('reads the service target from a single link', () => {
    expect(
      serviceLinkTarget({
        header: `<${SERVICE_URL}>; rel="service"`,
        baseUrl: SPACES_URL
      })
    ).toBe(SERVICE_URL)
  })

  it('finds the service link among others, with commas in quoted params', () => {
    const header =
      '<https://host.example/a>; rel="next"; title="a, b", ' +
      `<${SERVICE_URL}>; rel=service`
    expect(serviceLinkTarget({ header, baseUrl: SPACES_URL })).toBe(SERVICE_URL)
  })

  it('matches one of several relation types, case-insensitively', () => {
    expect(
      serviceLinkTarget({
        header: `<${SERVICE_URL}>; rel="describedby SERVICE"`,
        baseUrl: SPACES_URL
      })
    ).toBe(SERVICE_URL)
  })

  it('resolves a relative target against the response URL', () => {
    expect(
      serviceLinkTarget({
        header: '<service>; rel="service"',
        baseUrl: 'https://host.example/pws/space/s/c/r'
      })
    ).toBe('https://host.example/pws/space/s/c/service')
  })

  it('answers undefined with no header or no service link', () => {
    expect(serviceLinkTarget({ header: null, baseUrl: SPACES_URL })).toBe(
      undefined
    )
    expect(
      serviceLinkTarget({
        header: '<https://host.example/a>; rel="service-desc"',
        baseUrl: SPACES_URL
      })
    ).toBe(undefined)
  })
})

describe('selectServiceVersion', () => {
  it('chooses the v0.5 entry and exposes its spaces URL and features', () => {
    const info = selectServiceVersion(exampleDescription())
    expect(info.version).toBe('0.5')
    expect(info.entry.version).toBe('0.5')
    expect(info.spacesUrl).toBe('https://host.example/pws/spaces/')
    expect(info.entry.features).toEqual([
      'listing',
      'collection-management',
      'future-token'
    ])
    expect(info.entries[PWS_SPEC_ID]).toBe(info.entry)
    expect(info.description.url).toBe(SERVICE_URL)
  })

  it('carries unknown feature tokens and reads an absent token as unsupported', () => {
    const info = selectServiceVersion(exampleDescription())
    const core = (feature: string): boolean =>
      info.hasFeature({ spec: PWS_SPEC_ID, feature })
    expect(core('future-token')).toBe(true)
    expect(core('collection-management')).toBe(true)
    expect(core('quotas')).toBe(false)
  })

  it('reads an absent features array as no features', () => {
    const info = selectServiceVersion(describing({ pws: [{ version: '0.5' }] }))
    expect(info.hasFeature({ spec: PWS_SPEC_ID, feature: 'listing' })).toBe(
      false
    )
  })

  it('canonicalizes a spaces URL advertised without its trailing slash', () => {
    const info = selectServiceVersion(
      describing({
        pws: [{ version: '0.5', spaces: 'https://host.example/pws/spaces' }]
      })
    )
    expect(info.spacesUrl).toBe('https://host.example/pws/spaces/')
  })

  it('leaves spacesUrl absent when the entry has no spaces member', () => {
    const info = selectServiceVersion(
      describing({ pws: [{ version: '0.5', features: ['listing'] }] })
    )
    expect(info.spacesUrl).toBe(undefined)
    expect('spacesUrl' in info).toBe(false)
  })

  it('ignores an entry without a version', () => {
    const info = selectServiceVersion(
      describing({
        pws: [
          { spaces: 'https://evil.example/spaces/' },
          { version: '0.5', spaces: 'https://host.example/pws/spaces/' }
        ]
      })
    )
    expect(info.spacesUrl).toBe('https://host.example/pws/spaces/')
  })

  it('ignores unknown specs keys, including near-miss identifiers', () => {
    const attempt = (): unknown =>
      selectServiceVersion({
        url: SERVICE_URL,
        specs: {
          'https://w3id.org/pws/': [{ version: '0.5' }],
          'http://w3id.org/pws': [{ version: '0.5' }],
          'https://example.com/other-spec': [{ version: '0.5' }],
          [AUTHZ_PROFILE_SPEC_ID]: [{ version: '0.1' }]
        }
      })
    expect(attempt).toThrow(IncompatibleServerError)
    expect(attempt).toThrow(/no version of https:\/\/w3id\.org\/pws this/)
  })

  it('refuses a server that lists only versions this client does not speak', () => {
    const attempt = (): unknown =>
      selectServiceVersion(
        describing({ pws: [{ version: '0.4' }, { version: '1.0' }] })
      )
    expect(attempt).toThrow(IncompatibleServerError)
    expect(attempt).toThrow(/offered: 0\.4, 1\.0/)
  })

  it('prefers the v0.2 authorization profile entry, which lists `zcapCaveats`', () => {
    const info = selectServiceVersion(
      describing({
        pws: [{ version: '0.5' }],
        authz: [
          { version: '0.1' },
          { version: '0.2', zcapCaveats: ['OwnResourcesOnly'] }
        ]
      })
    )
    const profile = info.entries[AUTHZ_PROFILE_SPEC_ID]
    expect(profile.version).toBe('0.2')
    expect(profile.zcapCaveats).toEqual(['OwnResourcesOnly'])
  })

  it('exposes the chosen authorization profile entry and its members', () => {
    const info = selectServiceVersion(exampleDescription())
    const profile = info.entries[AUTHZ_PROFILE_SPEC_ID]
    expect(profile.version).toBe('0.1')
    expect(profile.signatureAlgorithms).toEqual(['EdDSA'])
    expect(profile.zcapCryptosuites).toEqual(['eddsa-jcs-2022'])
    expect(info.entry.signatureAlgorithms).toBe(undefined)
  })

  it('refuses a server with a core entry but no authorization profile entry', () => {
    const attempt = (): unknown =>
      selectServiceVersion(
        describing({ pws: [{ version: '0.5' }], authz: null })
      )
    expect(attempt).toThrow(IncompatibleServerError)
    expect(attempt).toThrow(
      /no version of https:\/\/w3id\.org\/pws\/authz-profile this client speaks \(offered: none; supported: 0\.2, 0\.1\)/
    )
  })

  it('refuses a server that lists only profile versions this client does not speak', () => {
    const attempt = (): unknown =>
      selectServiceVersion(
        describing({
          pws: [{ version: '0.5' }],
          authz: [{ version: '0.3' }, { version: '1.0' }, { features: [] }]
        })
      )
    expect(attempt).toThrow(IncompatibleServerError)
    expect(attempt).toThrow(/authz-profile .*offered: 0\.3, 1\.0/)
  })

  it('reads a feature from the chosen entry of the named specification', () => {
    const didUrlTargets = (description: unknown): boolean =>
      selectServiceVersion(description).hasFeature({
        spec: AUTHZ_PROFILE_SPEC_ID,
        feature: 'did-url-targets'
      })
    expect(didUrlTargets(exampleDescription())).toBe(true)
    expect(didUrlTargets(describing({ pws: [{ version: '0.5' }] }))).toBe(false)
    expect(
      didUrlTargets(
        describing({
          pws: [{ version: '0.5', features: ['did-url-targets'] }],
          authz: [{ version: '0.1', features: ['other-token'] }]
        })
      )
    ).toBe(false)
  })

  it('keeps the tokens of each specification apart', () => {
    const info = selectServiceVersion(exampleDescription())
    expect(
      info.hasFeature({ spec: PWS_SPEC_ID, feature: 'did-url-targets' })
    ).toBe(false)
    expect(
      info.hasFeature({ spec: AUTHZ_PROFILE_SPEC_ID, feature: 'listing' })
    ).toBe(false)
  })

  it('reads a feature of a companion specification at a version it speaks', () => {
    const description = exampleDescription()
    description.specs[ENCRYPTED_COLLECTIONS_SPEC_ID] = [
      { version: '0.9', features: ['future-token'] },
      { version: '0.1', features: ['blinded-index-query'] }
    ]
    const info = selectServiceVersion(description)
    const spec = ENCRYPTED_COLLECTIONS_SPEC_ID
    expect(info.entries[spec]?.version).toBe('0.1')
    expect(info.hasFeature({ spec, feature: 'blinded-index-query' })).toBe(true)
    expect(info.hasFeature({ spec, feature: 'future-token' })).toBe(false)
    expect(info.hasFeature({ spec, feature: 'listing' })).toBe(false)
  })

  it.each([
    CLIENT_ANNEX_SPEC_ID,
    ENCRYPTED_COLLECTIONS_SPEC_ID,
    REPLICATION_SPEC_ID,
    WALLET_PROFILE_SPEC_ID
  ])('chooses the v0.1 entry of the companion %s', spec => {
    const description = exampleDescription()
    description.specs[spec] = [{ version: '0.1', features: ['a-token'] }]
    const info = selectServiceVersion(description)
    expect(info.hasFeature({ spec, feature: 'a-token' })).toBe(true)
  })

  it('accepts a server that lists no companion, or none at a version it speaks', () => {
    const description = exampleDescription()
    description.specs[REPLICATION_SPEC_ID] = [
      { version: '0.9', features: ['listing'] }
    ]
    const info = selectServiceVersion(description)
    expect(REPLICATION_SPEC_ID in info.entries).toBe(false)
    expect(ENCRYPTED_COLLECTIONS_SPEC_ID in info.entries).toBe(false)
    for (const spec of [REPLICATION_SPEC_ID, ENCRYPTED_COLLECTIONS_SPEC_ID]) {
      expect(info.hasFeature({ spec, feature: 'listing' })).toBe(false)
    }
  })

  it('answers false for a specification the client does not know', () => {
    const description = exampleDescription()
    description.specs['https://example.com/other-spec'] = [
      { version: '0.1', features: ['listing'] }
    ]
    const info = selectServiceVersion(description)
    for (const spec of [
      'https://example.com/other-spec',
      'toString',
      '__proto__'
    ]) {
      expect(info.hasFeature({ spec, feature: 'listing' })).toBe(false)
    }
  })

  it.each([
    ['a string', 'listing'],
    ['an array with a non-string', ['listing', 7]],
    ['null', null]
  ])(
    'reads a companion entry whose features is %s as absent',
    (_label, features) => {
      const description = exampleDescription()
      description.specs[REPLICATION_SPEC_ID] = [{ version: '0.1', features }]
      const info = selectServiceVersion(description)
      expect(REPLICATION_SPEC_ID in info.entries).toBe(false)
      expect(
        info.hasFeature({ spec: REPLICATION_SPEC_ID, feature: 'listing' })
      ).toBe(false)
    }
  )

  it.each([
    ['a non-object', 'nope'],
    ['null', null],
    ['a document without url', { specs: describing({ pws: [] }).specs }],
    ['a document without specs', { url: SERVICE_URL }],
    ['an array specs', { url: SERVICE_URL, specs: [] }],
    ['a non-array version list', describing({ pws: { version: '0.5' } })],
    [
      'a relative spaces URL',
      describing({ pws: [{ version: '0.5', spaces: '/spaces/' }] })
    ],
    [
      'a non-array features member',
      describing({ pws: [{ version: '0.5', features: 'listing' }] })
    ],
    [
      'a non-array profile version list',
      describing({ pws: [{ version: '0.5' }], authz: { version: '0.1' } })
    ],
    [
      'a profile features member that is not an array of strings',
      describing({
        pws: [{ version: '0.5' }],
        authz: [{ version: '0.1', features: ['did-url-targets', 7] }]
      })
    ]
  ])('refuses %s with IncompatibleServerError', (_label, description) => {
    expect(() => selectServiceVersion(description)).toThrow(
      IncompatibleServerError
    )
  })

  it('does not look at instance', () => {
    const description = exampleDescription()
    const withOddInstance = {
      ...description,
      instance: { name: 42, version: ['x'] }
    }
    expect(selectServiceVersion(withOddInstance).version).toBe('0.5')
    const withoutInstance = { url: description.url, specs: description.specs }
    expect(selectServiceVersion(withoutInstance).version).toBe('0.5')
  })
})

/**
 * One request the stubbed global `fetch` saw.
 */
interface FetchCall {
  url: string
  method: string
  headers: Record<string, string>
}

/**
 * Stubs the global `fetch`: a `HEAD` of any URL answers the probe (a status
 * and an optional `Link` header), and a `GET` of either service URL answers
 * the service description `body`.
 *
 * @param options {object}
 * @param [options.probeStatus] {number}   the `HEAD` status, default 404
 * @param [options.link] {string | null}   the `Link` header, `null` for none
 * @param [options.probeUrl] {string}   the URL the `HEAD` response reports,
 *   as after a followed redirect
 * @param [options.body] {string}   the service description response body
 * @param [options.serviceStatus] {number}   the service `GET` status
 * @returns {FetchCall[]}   the recorded calls
 */
function stubDiscovery({
  probeStatus = 404,
  link = `<${ALICE_SERVICE_URL}>; rel="service"`,
  probeUrl,
  body = JSON.stringify(exampleDescription()),
  serviceStatus = 200
}: {
  probeStatus?: number
  link?: string | null
  probeUrl?: string
  body?: string
  serviceStatus?: number
} = {}): FetchCall[] {
  const calls: FetchCall[] = []
  vi.stubGlobal('fetch', async (url: string, init: RequestInit = {}) => {
    const method = init.method ?? 'GET'
    calls.push({
      url,
      method,
      headers: (init.headers ?? {}) as Record<string, string>
    })
    if (method === 'HEAD') {
      const probe = new Response(null, {
        status: probeStatus,
        headers: link === null ? {} : { link }
      })
      if (probeUrl !== undefined) {
        Object.defineProperty(probe, 'url', { value: probeUrl })
      }
      return probe
    }
    if (url === SERVICE_URL || url === ALICE_SERVICE_URL) {
      return new Response(body, {
        status: serviceStatus,
        headers: { 'content-type': 'application/json' }
      })
    }
    throw new Error(`unexpected fetch ${method} ${url}`)
  })
  return calls
}

/**
 * A stub `ZcapClient` that records signed requests and answers each with
 * `data`.
 *
 * @param [data] {unknown}   the signed response body
 * @returns {{ zcapClient: ZcapClientType, signed: RequestArgs[] }}
 */
function stubZcapClient(data: unknown = { id: 'new-space' }): {
  zcapClient: ZcapClientType
  signed: RequestArgs[]
} {
  const signed: RequestArgs[] = []
  const zcapClient = {
    invocationSigner: { id: 'did:example:alice#key-1' },
    async request(args: RequestArgs): Promise<HttpResponse> {
      signed.push(args)
      return jsonResponse({
        data,
        status: 201,
        headers: { location: 'https://host.example/pws/space/new-space/' }
      })
    }
  } as unknown as ZcapClientType
  return { zcapClient, signed }
}

type ZcapClientType = ConstructorParameters<typeof PwsClient>[0]['zcapClient']

/**
 * Builds a `PwsClient` over a stub `ZcapClient`, from {@link BASE_URL}.
 *
 * @param [options] {object}
 * @param [options.data] {unknown}   the signed response body
 * @param [options.serviceDescription] {ServiceDescription}
 * @returns {{ pws: PwsClient, signed: RequestArgs[] }}
 */
function client({
  data,
  serviceDescription
}: {
  data?: unknown
  serviceDescription?: ServiceDescription
} = {}): {
  pws: PwsClient
  signed: RequestArgs[]
} {
  const { zcapClient, signed } = stubZcapClient(data)
  const pws = new PwsClient({
    baseServerUrl: BASE_URL,
    zcapClient,
    serviceDescription
  })
  return { pws, signed }
}

/**
 * Builds a `PwsClient` fixed on the Space at `spaceUrl`.
 *
 * @param [options] {object}
 * @param [options.spaceUrl] {string}   defaults to {@link ALICE_URL}
 * @param [options.serviceDescription] {ServiceDescription}
 * @returns {{ pws: PwsClient, signed: RequestArgs[] }}
 */
function spaceClient({
  spaceUrl = ALICE_URL,
  serviceDescription
}: {
  spaceUrl?: string
  serviceDescription?: ServiceDescription
} = {}): { pws: PwsClient; signed: RequestArgs[] } {
  const { zcapClient, signed } = stubZcapClient()
  const pws = PwsClient.forSpace({ spaceUrl, zcapClient, serviceDescription })
  return { pws, signed }
}

/**
 * The fixture description with its `url` and `spaces` members replaced.
 *
 * @param [options] {object}
 * @param [options.url] {string}
 * @param [options.spaces] {string | null}   `null` omits the member
 * @returns {ServiceDescription}
 */
function descriptionWith({
  url = SERVICE_URL,
  spaces = SPACES_URL
}: { url?: string; spaces?: string | null } = {}): ServiceDescription {
  return {
    url,
    specs: {
      [PWS_SPEC_ID]: [
        spaces === null ? { version: '0.5' } : { version: '0.5', spaces }
      ],
      [AUTHZ_PROFILE_SPEC_ID]: [{ version: '0.1' }]
    }
  }
}

afterEach(() => {
  vi.unstubAllGlobals()
})

describe('readServiceDescription', () => {
  it('reads the document with one unsigned GET and selects a version', async () => {
    const calls = stubDiscovery()
    const info = await readServiceDescription({ serviceUrl: SERVICE_URL })
    expect(info.version).toBe('0.5')
    expect(info.spacesUrl).toBe(SPACES_URL)
    expect(calls.map(call => `${call.method} ${call.url}`)).toEqual([
      `GET ${SERVICE_URL}`
    ])
  })

  it('asks fetch not to follow a redirect, and refuses one', async () => {
    const inits: RequestInit[] = []
    vi.stubGlobal('fetch', async (_url: string, init: RequestInit = {}) => {
      inits.push(init)
      return new Response(null, {
        status: 307,
        headers: { location: 'http://127.0.0.1:8080/admin' }
      })
    })
    await expect(
      readServiceDescription({ serviceUrl: SERVICE_URL })
    ).rejects.toThrow(IncompatibleServerError)
    expect(inits.map(init => init.redirect)).toEqual(['manual'])
  })

  it('is exported from the core entry', () => {
    expect(readServiceDescriptionFromIndex).toBe(readServiceDescription)
  })
})

describe('PwsClient.service() from a base server URL', () => {
  it('GETs {base}service unsigned, with no HEAD probe', async () => {
    const calls = stubDiscovery()
    const { pws, signed } = client()
    const info = await pws.service()
    expect(info.version).toBe('0.5')
    expect(info.spacesUrl).toBe(SPACES_URL)
    expect(calls.map(call => `${call.method} ${call.url}`)).toEqual([
      `GET ${SERVICE_URL}`
    ])
    const headerNames = calls.flatMap(call =>
      Object.keys(call.headers).map(name => name.toLowerCase())
    )
    expect(headerNames).not.toContain('authorization')
    expect(headerNames).not.toContain('capability-invocation')
    expect(signed).toEqual([])
  })

  it('memoizes discovery across calls and signed requests', async () => {
    const calls = stubDiscovery()
    const { pws } = client()
    await Promise.all([pws.service(), pws.service()])
    await pws.spaceAt('https://host.example/pws/space/s/').describe()
    expect(calls).toHaveLength(1)
  })

  it('discovers again on refresh', async () => {
    const calls = stubDiscovery()
    const { pws } = client()
    await pws.service()
    await pws.service({ refresh: true })
    expect(calls).toHaveLength(2)
  })

  it('refuses a service description that is not JSON', async () => {
    stubDiscovery({ body: '<html>' })
    await expect(client().pws.service()).rejects.toThrow(
      IncompatibleServerError
    )
  })

  it('refuses a service URL that answers 404 or 501', async () => {
    for (const serviceStatus of [404, 501]) {
      stubDiscovery({ serviceStatus, body: '' })
      await expect(client().pws.service()).rejects.toThrow(
        IncompatibleServerError
      )
    }
  })

  it('reports a transient service URL failure as one, and retries', async () => {
    stubDiscovery({ serviceStatus: 503, body: '' })
    const { pws } = client()
    const failure = pws.service()
    await expect(failure).rejects.toThrow(PwsServerError)
    await expect(failure).rejects.not.toThrow(IncompatibleServerError)
    stubDiscovery()
    expect((await pws.service()).version).toBe('0.5')
  })
})

describe('the description is checked against the base', () => {
  it('passes a description that agrees with the base', async () => {
    stubDiscovery()
    expect((await client().pws.service()).version).toBe('0.5')
    const calls = stubDiscovery()
    const { pws } = client({ serviceDescription: descriptionWith() })
    expect((await pws.service()).version).toBe('0.5')
    expect(calls).toEqual([])
  })

  it('refuses a description whose url differs, naming both URLs', async () => {
    const other = descriptionWith({ url: 'https://other.example/service' })
    const failure = client({ serviceDescription: other }).pws.service()
    await expect(failure).rejects.toThrow(IncompatibleServerError)
    await expect(failure).rejects.toThrow('https://other.example/service')
    await expect(failure).rejects.toThrow(SERVICE_URL)
  })

  it('refuses a description fetched from the base that names another url', async () => {
    stubDiscovery({
      body: JSON.stringify(descriptionWith({ url: 'https://other.example/s' }))
    })
    await expect(client().pws.service()).rejects.toThrow(
      IncompatibleServerError
    )
  })

  it('refuses a description whose spaces differs, naming both URLs', async () => {
    const other = descriptionWith({
      spaces: 'https://host.example/else/spaces/'
    })
    const failure = client({ serviceDescription: other }).pws.service()
    await expect(failure).rejects.toThrow(IncompatibleServerError)
    await expect(failure).rejects.toThrow('https://host.example/else/spaces/')
    await expect(failure).rejects.toThrow(SPACES_URL)
  })

  it('accepts a spaces URL advertised without its trailing slash', async () => {
    const slashless = descriptionWith({
      spaces: 'https://host.example/pws/spaces'
    })
    const { pws } = client({ serviceDescription: slashless })
    expect((await pws.service()).spacesUrl).toBe(SPACES_URL)
  })

  it('passes a description with no spaces, then refuses createSpace and listSpaces', async () => {
    const { pws, signed } = client({
      serviceDescription: descriptionWith({ spaces: null })
    })
    expect((await pws.service()).spacesUrl).toBeUndefined()
    await expect(pws.createSpace()).rejects.toThrow(NotSupportedError)
    await expect(pws.listSpaces()).rejects.toThrow(
      `The server at "${SERVICE_URL}" does not implement the Spaces Repository`
    )
    expect(signed).toEqual([])
  })

  it('refuses a cached description with no understood version', async () => {
    const calls = stubDiscovery()
    const { pws } = client({
      serviceDescription: {
        url: SERVICE_URL,
        specs: {
          [PWS_SPEC_ID]: [{ version: '0.4' }],
          [AUTHZ_PROFILE_SPEC_ID]: [{ version: '0.1' }]
        }
      }
    })
    await expect(pws.service()).rejects.toThrow(IncompatibleServerError)
    expect(calls).toEqual([])
  })

  it('accepts a cached description whose url serializes to {base}service', async () => {
    const { pws } = client({
      serviceDescription: descriptionWith({
        url: 'https://HOST.example:443/pws/service'
      })
    })
    expect((await pws.service()).version).toBe('0.5')
  })
})

describe('PwsClient.forSpace()', () => {
  it('HEADs the Space URL, follows the service link, and GETs it unsigned', async () => {
    const calls = stubDiscovery()
    const { pws, signed } = spaceClient()
    const info = await pws.service()
    expect(info.version).toBe('0.5')
    expect(calls.map(call => `${call.method} ${call.url}`)).toEqual([
      `HEAD ${ALICE_URL}`,
      `GET ${ALICE_SERVICE_URL}`
    ])
    const headerNames = calls.flatMap(call =>
      Object.keys(call.headers).map(name => name.toLowerCase())
    )
    expect(headerNames).not.toContain('authorization')
    expect(signed).toEqual([])
  })

  it('does not check the description against any base', async () => {
    const calls = stubDiscovery({
      body: JSON.stringify(
        descriptionWith({
          url: 'https://elsewhere.example/service',
          spaces: 'https://elsewhere.example/spaces/'
        })
      )
    })
    const info = await spaceClient().pws.service()
    expect(info.version).toBe('0.5')
    expect(calls).toHaveLength(2)
    const cached = spaceClient({
      serviceDescription: descriptionWith({
        url: 'https://elsewhere.example/s'
      })
    })
    expect((await cached.pws.service()).version).toBe('0.5')
  })

  it('exposes spaceUrl and no baseServerUrl', () => {
    const { pws } = spaceClient({ spaceUrl: 'https://ALICE.example:443' })
    expect(pws.spaceUrl).toBe(ALICE_URL)
    expect(pws.baseServerUrl).toBeUndefined()
  })

  it('opens the fixed Space and its Collections at the origin', () => {
    const { pws } = spaceClient()
    expect(pws.spaceAt(pws.spaceUrl!).collection('posts').url).toBe(
      'https://alice.example/posts/'
    )
  })

  it('throws NotSupportedError from space(id), createSpace() and listSpaces()', async () => {
    const { pws, signed } = spaceClient()
    expect(() => pws.space('s')).toThrow(NotSupportedError)
    await expect(pws.createSpace()).rejects.toThrow(NotSupportedError)
    await expect(pws.listSpaces()).rejects.toThrow(NotSupportedError)
    expect(signed).toEqual([])
  })

  it('refuses both a zcapClient and a signer, or neither', () => {
    const { zcapClient } = stubZcapClient()
    expect(() =>
      PwsClient.forSpace({
        spaceUrl: ALICE_URL,
        zcapClient,
        signer: {} as never
      } as unknown as Parameters<typeof PwsClient.forSpace>[0])
    ).toThrow(ValidationError)
    expect(() =>
      PwsClient.forSpace({ spaceUrl: ALICE_URL } as unknown as Parameters<
        typeof PwsClient.forSpace
      >[0])
    ).toThrow(ValidationError)
  })

  it('refuses a spaceUrl that is not an http(s) URL', () => {
    const { zcapClient } = stubZcapClient()
    for (const spaceUrl of ['ftp://alice.example/', 'not a url', '/space/s/']) {
      expect(() => PwsClient.forSpace({ spaceUrl, zcapClient })).toThrow(
        ValidationError
      )
    }
  })
})

describe('PwsClient.service() on a client fixed on a Space (forSpace)', () => {
  it('reads the link from a 308 or any other probe status', async () => {
    stubDiscovery({ probeStatus: 308 })
    expect((await spaceClient().pws.service()).version).toBe('0.5')
  })

  it('memoizes the probe and the read together', async () => {
    const calls = stubDiscovery()
    const { pws } = spaceClient()
    await Promise.all([pws.service(), pws.service()])
    expect(calls).toHaveLength(2)
    await pws.service({ refresh: true })
    expect(calls).toHaveLength(4)
  })

  it('refuses a server whose response has no service link (pre-0.5)', async () => {
    stubDiscovery({ link: null })
    await expect(spaceClient().pws.service()).rejects.toThrow(
      IncompatibleServerError
    )
  })

  it('refuses a service link whose target answers 404', async () => {
    stubDiscovery({ serviceStatus: 404, body: '' })
    await expect(spaceClient().pws.service()).rejects.toThrow(
      IncompatibleServerError
    )
  })

  it.each([
    ['another host', 'https://internal.example/admin'],
    ['another port', 'https://alice.example:8443/service'],
    ['another scheme', 'http://alice.example/service'],
    ['a loopback address', 'http://127.0.0.1:8080/admin']
  ])('refuses a service link on %s, and sends no GET', async (_, target) => {
    const calls = stubDiscovery({ link: `<${target}>; rel="service"` })
    const failure = spaceClient().pws.service()
    await expect(failure).rejects.toThrow(IncompatibleServerError)
    await expect(failure).rejects.toThrow(target)
    expect(calls.map(call => call.method)).toEqual(['HEAD'])
  })

  it('refuses a probe redirected to another origin, without its status', async () => {
    const internalUrl = 'http://127.0.0.1:8080/admin'
    const calls = stubDiscovery({
      probeUrl: internalUrl,
      probeStatus: 403,
      link: `<http://127.0.0.1:8080/service>; rel="service"`
    })
    const failure = spaceClient().pws.service()
    await expect(failure).rejects.toThrow(IncompatibleServerError)
    await expect(failure).rejects.toThrow(internalUrl)
    await expect(failure).rejects.not.toThrow('403')
    expect(calls.map(call => call.method)).toEqual(['HEAD'])
  })

  it('reports a redirected probe the same way whatever it answered', async () => {
    const messages: string[] = []
    for (const probeStatus of [200, 404, 503]) {
      stubDiscovery({
        probeUrl: 'http://127.0.0.1:8080/admin',
        probeStatus,
        link: null
      })
      const err = await spaceClient()
        .pws.service()
        .catch((caught: unknown) => caught)
      expect(err).toBeInstanceOf(IncompatibleServerError)
      messages.push((err as Error).message)
    }
    expect(new Set(messages).size).toBe(1)
  })

  it('follows a probe redirected within the origin', async () => {
    const calls = stubDiscovery({
      probeUrl: 'https://alice.example/space/',
      link: '<../service>; rel="service"'
    })
    expect((await spaceClient().pws.service()).version).toBe('0.5')
    expect(calls.at(-1)?.url).toBe(ALICE_SERVICE_URL)
  })

  it('follows a relative service link', async () => {
    const calls = stubDiscovery({ link: '</service>; rel="service"' })
    expect((await spaceClient().pws.service()).version).toBe('0.5')
    expect(calls.at(-1)?.url).toBe(ALICE_SERVICE_URL)
  })

  it('does not follow a redirect from the service link target', async () => {
    const calls = stubDiscovery({ serviceStatus: 302, body: '' })
    const failure = spaceClient().pws.service()
    await expect(failure).rejects.toThrow(IncompatibleServerError)
    await expect(failure).rejects.toThrow('redirect')
    expect(calls).toHaveLength(2)
  })

  it('reports a server fault without the link as transient, and retries', async () => {
    stubDiscovery({ probeStatus: 503, link: null })
    const { pws } = spaceClient()
    const failure = pws.service()
    await expect(failure).rejects.toThrow(PwsServerError)
    await expect(failure).rejects.not.toThrow(IncompatibleServerError)
    stubDiscovery()
    expect((await pws.service()).version).toBe('0.5')
  })

  it.each([501, 505, 507])(
    'refuses a %i probe without the link as incompatible, with no status',
    async probeStatus => {
      stubDiscovery({ probeStatus, link: null })
      const failure = spaceClient().pws.service()
      await expect(failure).rejects.toThrow(IncompatibleServerError)
      await expect(failure).rejects.toMatchObject({ status: undefined })
    }
  )
})

describe('PwsClient construction', () => {
  const { zcapClient } = stubZcapClient()

  it('exposes baseServerUrl in canonical form', () => {
    expect(
      new PwsClient({ baseServerUrl: BASE_URL, zcapClient })
    ).toMatchObject({ baseServerUrl: BASE_URL })
    expect(
      new PwsClient({ baseServerUrl: 'https://h/pws', zcapClient })
        .baseServerUrl
    ).toBe('https://h/pws/')
    expect(
      new PwsClient({ baseServerUrl: 'https://HOST.example:443', zcapClient })
        .baseServerUrl
    ).toBe('https://host.example/')
    expect(
      new PwsClient({ baseServerUrl: BASE_URL, zcapClient }).spaceUrl
    ).toBeUndefined()
  })

  it('refuses a base that is not an absolute http(s) URL without query or fragment', () => {
    for (const baseServerUrl of [
      'not a url',
      '/pws/',
      'ftp://h/pws/',
      'file:///pws/',
      'https://h/pws/?q=1',
      'https://h/pws/#frag'
    ]) {
      expect(() => new PwsClient({ baseServerUrl, zcapClient })).toThrow(
        ValidationError
      )
      expect(() =>
        PwsClient.fromSigner({ baseServerUrl, signer: {} as never })
      ).toThrow(ValidationError)
    }
  })
})

describe('the discovery gate on signed requests', () => {
  it('stops a signed read before signing, instead of resolving to null', async () => {
    stubDiscovery({ serviceStatus: 404, body: '' })
    const { pws, signed } = client()
    await expect(
      pws.spaceAt('https://host.example/pws/space/s/').describe()
    ).rejects.toThrow(IncompatibleServerError)
    await expect(
      pws.request({ url: 'https://host.example/pws/space/s/' })
    ).rejects.toThrow(IncompatibleServerError)
    expect(signed).toEqual([])
  })

  it('does not gate unsigned public reads', async () => {
    const calls: string[] = []
    vi.stubGlobal('fetch', async (input: string | Request) => {
      calls.push(requestUrl(input))
      return new Response(JSON.stringify({ hello: 'world' }), {
        headers: { 'content-type': 'application/json' }
      })
    })
    const { pws } = client()
    await pws.publicRead({ resourceUrl: 'https://other.example/space/s/c/r' })
    expect(calls).toEqual(['https://other.example/space/s/c/r'])
  })
})

describe('the Spaces Repository URL', () => {
  it('createSpace and listSpaces address {base}spaces/', async () => {
    const description = descriptionWith()
    const { pws, signed } = client({ serviceDescription: description })
    const space = await pws.createSpace({ name: 'Home' })
    expect(signed[0]?.url).toBe(SPACES_URL)
    expect(signed[0]?.method).toBe('POST')
    expect(signed[0]?.json).not.toHaveProperty('type')
    // The handle opens on the response's `Location`.
    expect(space.url).toBe('https://host.example/pws/space/new-space/')

    const typed = client({ serviceDescription: description })
    await typed.pws.createSpace({
      name: 'Clients',
      type: ['AuxiliarySpace', 'Space']
    })
    expect(typed.signed[0]?.json).toMatchObject({
      name: 'Clients',
      type: ['AuxiliarySpace', 'Space']
    })

    const listing = client({
      data: { url: SPACES_URL, totalItems: 0, items: [] },
      serviceDescription: description
    })
    await listing.pws.listSpaces()
    expect(listing.signed[0]?.url).toBe(SPACES_URL)
    expect(listing.signed[0]?.method).toBe('GET')
  })
})
