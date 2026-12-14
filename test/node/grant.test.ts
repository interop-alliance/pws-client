/*!
 * Copyright (c) 2026 Interop Alliance. All rights reserved.
 */
/**
 * Unit tests for the delegation primitive. `delegateGrant` maps `GrantOptions`
 * onto `zcapClient.delegate(...)`, normalizing action verbs to uppercase so a
 * lowercase grant (`'get'`) still validates on the server (which matches
 * actions case-sensitively against `'GET'`). A stub `ZcapClient` captures the
 * delegate args, so no signer or server is involved.
 */
import { afterEach, describe, it, expect, vi } from 'vitest'

import {
  AUTHZ_PROFILE_SPEC_ID,
  CaveatNotSupportedError,
  IncompatibleServerError,
  OWN_RESOURCES_ONLY_CAVEAT,
  NotSupportedError,
  TargetDereferenceError,
  ValidationError,
  PwsClient,
  allowsAction
} from '../../src/index.js'
import type { Collection, IZcap, Space } from '../../src/index.js'
import { rootCapabilityId } from '../../src/paths/index.js'
import {
  clientWithRequestSpy,
  serviceDescriptionFor,
  serviceUrlFor,
  baseServerUrlFor,
  spaceUrlFor
} from '../helpers/stubClient.js'

interface DelegateArgs {
  controller?: string
  invocationTarget?: string
  allowedActions?: string[]
  expires?: string | Date
  capability?: unknown
  caveats?: unknown
}

/**
 * Builds a `PwsClient` over a stub `ZcapClient` that records the most recent
 * `delegate(...)` call and echoes its args back as the delegated zcap.
 *
 * @returns {object}
 * @returns return.client {PwsClient}
 * @returns return.lastDelegate {function} returns the captured delegate args
 */
function clientWithDelegateSpy(): {
  client: PwsClient
  lastDelegate: () => DelegateArgs | undefined
} {
  let captured: DelegateArgs | undefined
  const zcapClient = {
    invocationSigner: { id: 'did:example:alice#key-1' },
    async delegate(args: DelegateArgs) {
      captured = args
      return { ...args, allowedAction: args.allowedActions }
    }
  } as unknown as ConstructorParameters<typeof PwsClient>[0]['zcapClient']
  const client = new PwsClient({
    baseServerUrl: baseServerUrlFor(),
    zcapClient,
    serviceDescription: serviceDescriptionFor()
  })
  return { client, lastDelegate: () => captured }
}

describe('pws.grant (delegation)', () => {
  it('normalizes lowercase actions to uppercase before signing', async () => {
    const { client, lastDelegate } = clientWithDelegateSpy()
    await client.grant({
      to: 'did:example:bob',
      actions: ['get'],
      target: 'https://pws.example/space/s/c/r'
    })
    expect(lastDelegate()?.allowedActions).toEqual(['GET'])
  })

  it('passes through controller, invocationTarget, expires and capability', async () => {
    const { client, lastDelegate } = clientWithDelegateSpy()
    const expires = '2026-01-01T00:00:00Z'
    const parent = {
      id: 'urn:zcap:parent',
      invocationTarget: 'https://pws.example/space/s'
    }
    await client.grant({
      to: 'did:example:bob',
      actions: ['GET', 'put'],
      target: 'https://pws.example/space/s',
      expires,
      capability: parent as never
    })
    const args = lastDelegate()
    expect(args?.controller).toBe('did:example:bob')
    expect(args?.invocationTarget).toBe('https://pws.example/space/s')
    expect(args?.allowedActions).toEqual(['GET', 'PUT'])
    expect(args?.expires).toBe(expires)
    expect(args?.capability).toBe(parent)
  })
})

/**
 * A grant handed a parent `capability` attenuates it. Without one, `spaceUrl`
 * decides the root: given, the grant roots at the Space's root capability and
 * carries the narrower target as an attenuated `invocationTarget`; absent, it
 * roots at the target's own root capability (ezcap's default). Both grant the
 * same access, but only a Space-rooted chain can be revoked (revocation is
 * Space-scoped and the endpoint requires the chain to root exactly in the
 * Space). The `space` / `collection` grant sugar fills `spaceUrl` from the
 * handle, so a grant made through a handle is always revocable.
 */
describe('grant rooting (revocability)', () => {
  const spaceRoot = rootCapabilityId(spaceUrlFor('s'))

  it('roots a collection grant at its space, attenuating the target', async () => {
    const { client, lastDelegate } = clientWithDelegateSpy()
    await client
      .spaceAt(spaceUrlFor('s'))
      .collection('c')
      .grant({
        to: 'did:example:bob',
        actions: ['GET']
      })

    const args = lastDelegate()
    expect(args?.capability).toBe(spaceRoot)
    expect(args?.invocationTarget).toBe('https://pws.example/space/s/c/')
  })

  it('roots a space grant at itself', async () => {
    const { client, lastDelegate } = clientWithDelegateSpy()
    await client
      .spaceAt(spaceUrlFor('s'))
      .grant({ to: 'did:example:bob', actions: ['GET'] })

    const args = lastDelegate()
    expect(args?.capability).toBe(spaceRoot)
    expect(args?.invocationTarget).toBe('https://pws.example/space/s/')
  })

  it('roots a handle grant at its space when the target is narrowed', async () => {
    const { client, lastDelegate } = clientWithDelegateSpy()
    await client.spaceAt(spaceUrlFor('s')).grant({
      to: 'did:example:bob',
      actions: ['GET'],
      target: 'https://pws.example/space/s/c/r'
    })

    expect(lastDelegate()?.capability).toBe(spaceRoot)
    expect(lastDelegate()?.invocationTarget).toBe(
      'https://pws.example/space/s/c/r'
    )
  })

  it('accepts the Space in its bare form as a target, delegating the canonical form', async () => {
    const { client, lastDelegate } = clientWithDelegateSpy()
    await client.spaceAt(spaceUrlFor('s')).grant({
      to: 'did:example:bob',
      actions: ['GET'],
      target: 'https://pws.example/space/s'
    })

    expect(lastDelegate()?.capability).toBe(spaceRoot)
    expect(lastDelegate()?.invocationTarget).toBe(
      'https://pws.example/space/s/'
    )
  })

  it('refuses a query-form target on the bare Space, which the server would refuse', async () => {
    const { client, lastDelegate } = clientWithDelegateSpy()
    await expect(
      client.spaceAt(spaceUrlFor('s')).grant({
        to: 'did:example:bob',
        actions: ['GET'],
        target: 'https://pws.example/space/s?x=1'
      })
    ).rejects.toBeInstanceOf(ValidationError)
    expect(lastDelegate()).toBeUndefined()
  })

  it('refuses a dot-segment target that escapes the Space once normalized', async () => {
    const { client, lastDelegate } = clientWithDelegateSpy()
    await expect(
      client.spaceAt(spaceUrlFor('s')).grant({
        to: 'did:example:bob',
        actions: ['GET'],
        target: 'https://pws.example/space/s/../other/'
      })
    ).rejects.toBeInstanceOf(ValidationError)
    expect(lastDelegate()).toBeUndefined()
  })

  it('refuses a sibling of the Space that shares its prefix', async () => {
    const { client, lastDelegate } = clientWithDelegateSpy()
    await expect(
      client.spaceAt(spaceUrlFor('s')).grant({
        to: 'did:example:bob',
        actions: ['GET'],
        target: 'https://pws.example/space/s-evil/'
      })
    ).rejects.toBeInstanceOf(ValidationError)
    expect(lastDelegate()).toBeUndefined()
  })

  it('refuses a handle grant whose target is outside its space', async () => {
    const { client, lastDelegate } = clientWithDelegateSpy()
    await expect(
      client
        .spaceAt(spaceUrlFor('s'))
        .collection('c')
        .grant({
          to: 'did:example:bob',
          actions: ['GET'],
          target: 'https://pws.example/space/other/c/'
        })
    ).rejects.toBeInstanceOf(ValidationError)
    expect(lastDelegate()).toBeUndefined()
  })

  it('re-delegation keeps the bound capability as the parent', async () => {
    const { client, lastDelegate } = clientWithDelegateSpy()
    const held = { id: 'urn:uuid:held', invocationTarget: spaceUrlFor('s') }
    await client
      .spaceAt(spaceUrlFor('s'), { capability: held as never })
      .collection('c')
      .grant({ to: 'did:example:bob', actions: ['GET'] })

    expect(lastDelegate()?.capability).toBe(held)
  })

  it('re-delegates from a Resource handle bound to a capability', async () => {
    const { client, lastDelegate } = clientWithDelegateSpy()
    const held = {
      id: 'urn:uuid:held',
      invocationTarget: `${spaceUrlFor('s')}c/r`
    }
    await client
      .spaceAt(spaceUrlFor('s'))
      .collection('c')
      .resource('r', { capability: held as never })
      .grant({ to: 'did:example:bob', actions: ['GET'] })

    expect(lastDelegate()?.capability).toBe(held)
    expect(lastDelegate()?.invocationTarget).toBe(`${spaceUrlFor('s')}c/r`)
  })

  it('roots a pws.grant with no spaceUrl at the target itself', async () => {
    // With no `spaceUrl` and no parent, the client does not guess a Space
    // from the target's shape: ezcap's default root names the target, which
    // is the same `urn:zcap:root:` id spelled out here.
    const { client, lastDelegate } = clientWithDelegateSpy()
    for (const target of [
      'https://pws.example/space/s/c/r',
      'https://pws.example/kms/keystores/k1',
      'https://elsewhere.example/space/s/c'
    ]) {
      await client.grant({ to: 'did:example:bob', actions: ['GET'], target })
      const args = lastDelegate()
      expect(args?.capability).toBeUndefined()
      expect(args?.invocationTarget).toBe(target)
    }
  })

  it('roots a pws.grant with spaceUrl at that Space', async () => {
    const { client, lastDelegate } = clientWithDelegateSpy()
    await client.grant({
      to: 'did:example:bob',
      actions: ['GET'],
      target: 'https://pws.example/space/s/c/r',
      spaceUrl: spaceUrlFor('s')
    })

    expect(lastDelegate()?.capability).toBe(spaceRoot)
    expect(lastDelegate()?.invocationTarget).toBe(
      'https://pws.example/space/s/c/r'
    )
  })

  it('canonicalizes spaceUrl before minting the root id', async () => {
    const { client, lastDelegate } = clientWithDelegateSpy()
    for (const spaceUrl of [
      'https://pws.example/space/s',
      'https://PWS.example:443/space/s//'
    ]) {
      await client.grant({
        to: 'did:example:bob',
        actions: ['GET'],
        target: 'https://pws.example/space/s/c/',
        spaceUrl
      })
      expect(lastDelegate()?.capability).toBe(spaceRoot)
    }
  })

  it('throws ValidationError when target is outside spaceUrl', async () => {
    const { client, lastDelegate } = clientWithDelegateSpy()
    for (const target of [
      'https://pws.example/space/other/c/r',
      'https://pws.example/space/s2/c/',
      'https://elsewhere.example/space/s/c/'
    ]) {
      await expect(
        client.grant({
          to: 'did:example:bob',
          actions: ['GET'],
          target,
          spaceUrl: spaceUrlFor('s')
        })
      ).rejects.toBeInstanceOf(ValidationError)
    }
    expect(lastDelegate()).toBeUndefined()
  })

  it('throws ValidationError when spaceUrl is not a Space URL', async () => {
    const { client } = clientWithDelegateSpy()
    await expect(
      client.grant({
        to: 'did:example:bob',
        actions: ['GET'],
        target: 'https://pws.example/space/s/c/',
        spaceUrl: 'https://pws.example/space/s/?q=1'
      })
    ).rejects.toBeInstanceOf(ValidationError)
  })

  it('keeps a path prefix the Space URL carries in the root id', async () => {
    const { client, lastDelegate } = clientWithDelegateSpy()
    const spaceUrl = 'https://host.example/pws/space/s/'

    await client
      .spaceAt(spaceUrl)
      .collection('c')
      .grant({
        to: 'did:example:bob',
        actions: ['GET']
      })

    expect(lastDelegate()?.capability).toBe(
      `urn:zcap:root:${encodeURIComponent('https://host.example/pws/space/s/')}`
    )
    expect(lastDelegate()?.invocationTarget).toBe(
      'https://host.example/pws/space/s/c/'
    )
  })
})

/**
 * Two hygiene properties of the entry point itself: a grant that names nothing
 * to delegate is refused as a `ValidationError` (ezcap would answer a raw
 * `TypeError`, which a consumer catching `PwsError` never sees), and
 * delegating never touches the invocation signer -- so a client built for
 * delegation alone can still hand out capabilities.
 */
describe('allowsAction', () => {
  const zcap = (allowedAction?: string | string[]) =>
    ({
      invocationTarget: 'https://pws.example/space/s/c/',
      allowedAction
    }) as never

  it('matches a listed action case-insensitively', () => {
    expect(allowsAction({ zcap: zcap(['get', 'PUT']), action: 'GET' })).toBe(
      true
    )
    expect(allowsAction({ zcap: zcap('post'), action: 'POST' })).toBe(true)
    expect(allowsAction({ zcap: zcap(['GET']), action: 'POST' })).toBe(false)
  })

  it('reads an absent or empty allowedAction, or no zcap, as unrestricted', () => {
    expect(allowsAction({ zcap: zcap(), action: 'DELETE' })).toBe(true)
    expect(allowsAction({ zcap: zcap([]), action: 'DELETE' })).toBe(true)
    expect(allowsAction({ action: 'DELETE' })).toBe(true)
  })
})

describe('pws.grant input validation', () => {
  it('throws ValidationError when neither target nor capability is given', async () => {
    const { client, lastDelegate } = clientWithDelegateSpy()
    await expect(
      client.grant({ to: 'did:example:bob', actions: ['GET'] })
    ).rejects.toBeInstanceOf(ValidationError)
    expect(lastDelegate()).toBeUndefined()
  })

  it('a delegation-only client can grant and build handles', async () => {
    let captured: DelegateArgs | undefined
    const zcapClient = {
      // No `invocationSigner`: this client delegates but never invokes.
      delegationSigner: { id: 'did:example:alice#key-1' },
      async delegate(args: DelegateArgs) {
        captured = args
        return args
      }
    } as unknown as ConstructorParameters<typeof PwsClient>[0]['zcapClient']
    const client = new PwsClient({
      baseServerUrl: baseServerUrlFor(),
      serviceDescription: serviceDescriptionFor(),
      zcapClient
    })

    expect(() => client.spaceAt(spaceUrlFor('s'))).not.toThrow()
    await client.grant({
      to: 'did:example:bob',
      actions: ['GET'],
      target: 'https://pws.example/space/s/c/r'
    })
    expect(captured?.controller).toBe('did:example:bob')

    await client
      .spaceAt(spaceUrlFor('s'))
      .grant({ to: 'did:example:bob', actions: ['GET'] })
    expect(captured?.invocationTarget).toBe('https://pws.example/space/s/')
  })
})

describe('pws.request action normalization', () => {
  it('signs a lowercase method under the uppercase action grant() delegates', async () => {
    const { client, lastRequest } = clientWithRequestSpy()
    await client.request({
      url: 'https://pws.example/space/s/c/r',
      method: 'put'
    })
    expect(lastRequest()?.method).toBe('PUT')
    expect(lastRequest()?.action).toBe('PUT')
  })

  it('uppercases an explicit lowercase action', async () => {
    const { client, lastRequest } = clientWithRequestSpy()
    await client.request({
      url: 'https://pws.example/space/s/c/r',
      method: 'POST',
      action: 'get'
    })
    expect(lastRequest()?.method).toBe('POST')
    expect(lastRequest()?.action).toBe('GET')
  })

  it('signs a HEAD request with the GET action', async () => {
    // HEAD is not an action of its own: a HEAD request is authorized as a
    // GET, so a GET grant covers it.
    const { client, lastRequest } = clientWithRequestSpy()
    await client.request({
      url: 'https://pws.example/space/s/c/r',
      method: 'head'
    })
    expect(lastRequest()?.method).toBe('HEAD')
    expect(lastRequest()?.action).toBe('GET')
  })

  it('signs a HEAD request under a GET grant with the GET action', async () => {
    const { client, lastRequest } = clientWithRequestSpy()
    const capability = {
      id: 'urn:zcap:delegated:abc',
      invocationTarget: 'https://pws.example/space/s/c/',
      allowedAction: ['GET']
    } as never
    await client.request({
      url: 'https://pws.example/space/s/c/r',
      method: 'HEAD',
      capability
    })
    expect(lastRequest()?.method).toBe('HEAD')
    expect(lastRequest()?.action).toBe('GET')
    expect(lastRequest()?.capability).toBe(capability)
  })

  it('signs an explicit action as given, on a HEAD request too', async () => {
    // The escape hatch does not rewrite a caller's action, so a conformance
    // test can still send the `HEAD` action a server refuses.
    const { client, lastRequest } = clientWithRequestSpy()
    await client.request({
      url: 'https://pws.example/space/s/c/r',
      method: 'HEAD',
      action: 'HEAD'
    })
    expect(lastRequest()?.action).toBe('HEAD')
  })
})

describe('grants from a Space handle with `didUrl`', () => {
  const SPACE = spaceUrlFor('s')
  const DID_URL = 'did:webvh:QmScid:alice.example/'

  /**
   * A client over a delegate spy whose server advertises `did-url-targets`
   * (unless `advertised` is false) and whose `dereferenceTarget` hook maps
   * `DID_URL` to the Space, with `aliases` mapped first.
   *
   * @param [options] {object}
   * @param [options.advertised] {boolean}
   * @param [options.aliases] {Record<string, string>}   DID URL to https URL
   * @returns {object} { client, lastDelegate, dereferenced }
   */
  function didUrlClient({
    advertised = true,
    aliases = {}
  }: { advertised?: boolean; aliases?: Record<string, string> } = {}): {
    client: PwsClient
    lastDelegate: () => DelegateArgs | undefined
    dereferenced: string[]
  } {
    let captured: DelegateArgs | undefined
    const dereferenced: string[] = []
    const description = serviceDescriptionFor()
    if (advertised) {
      for (const entry of description.specs[AUTHZ_PROFILE_SPEC_ID] ?? []) {
        entry.features = ['did-url-targets']
      }
    }
    const zcapClient = {
      invocationSigner: { id: 'did:example:alice#key-1' },
      async delegate(args: DelegateArgs) {
        captured = args
        return { ...args, allowedAction: args.allowedActions }
      }
    } as unknown as ConstructorParameters<typeof PwsClient>[0]['zcapClient']
    const client = new PwsClient({
      baseServerUrl: baseServerUrlFor(),
      zcapClient,
      serviceDescription: description,
      dereferenceTarget: async ({ invocationTarget }) => {
        dereferenced.push(invocationTarget)
        if (Object.hasOwn(aliases, invocationTarget)) {
          return aliases[invocationTarget] as string
        }
        if (!invocationTarget.startsWith(DID_URL)) {
          throw new Error(`No mapping for ${invocationTarget}.`)
        }
        return `${SPACE}${invocationTarget.slice(DID_URL.length)}`
      }
    })
    return { client, lastDelegate: () => captured, dereferenced }
  }

  const grantOptions = { to: 'did:example:bob', actions: ['GET' as const] }

  it('refuses a `didUrl` that is not a root DID URL, at the handle', () => {
    const { client, dereferenced } = didUrlClient()
    for (const didUrl of [
      'did:webvh:QmScid:alice.example',
      'did:webvh:QmScid:alice.example/?versionId=1',
      'did:webvh:QmScid:alice.example/#key',
      'https://alice.example/'
    ]) {
      expect(() => client.space('s', { didUrl })).toThrow(ValidationError)
      expect(() => client.spaceAt(SPACE, { didUrl })).toThrow(ValidationError)
    }
    expect(dereferenced).toEqual([])
  })

  it('roots a Space grant in the DID URL root', async () => {
    const { client, lastDelegate } = didUrlClient()
    await client.space('s', { didUrl: DID_URL }).grant(grantOptions)
    expect(lastDelegate()?.capability).toBe(rootCapabilityId(DID_URL))
    expect(lastDelegate()?.capability).toBe(
      `urn:zcap:root:${encodeURIComponent(DID_URL)}`
    )
    expect(lastDelegate()?.invocationTarget).toBe(DID_URL)
  })

  it('names the handle path within the Space on Collection and Resource grants', async () => {
    const { client, lastDelegate } = didUrlClient()
    const photos = client.space('s', { didUrl: DID_URL }).collection('photos')
    await photos.grant(grantOptions)
    expect(lastDelegate()?.capability).toBe(rootCapabilityId(DID_URL))
    expect(lastDelegate()?.invocationTarget).toBe(`${DID_URL}photos/`)

    await photos.resource('cat 1').grant(grantOptions)
    expect(lastDelegate()?.capability).toBe(rootCapabilityId(DID_URL))
    expect(lastDelegate()?.invocationTarget).toBe(`${DID_URL}photos/cat%201`)
  })

  it('translates an explicit https target, and takes a DID URL one as given', async () => {
    const { client, lastDelegate } = didUrlClient({
      aliases: { [`${DID_URL}pics/`]: `${SPACE}photos/` }
    })
    const space = client.space('s', { didUrl: DID_URL })
    await space.grant({ ...grantOptions, target: `${SPACE}photos/doc-1` })
    expect(lastDelegate()?.invocationTarget).toBe(`${DID_URL}photos/doc-1`)

    await space.grant({ ...grantOptions, target: `${DID_URL}pics/` })
    expect(lastDelegate()?.capability).toBe(rootCapabilityId(DID_URL))
    expect(lastDelegate()?.invocationTarget).toBe(`${DID_URL}pics/`)
  })

  it('refuses a target outside the Space, or with a query', async () => {
    const { client, lastDelegate } = didUrlClient({
      aliases: {
        [`${DID_URL}elsewhere/`]: spaceUrlFor('other'),
        [`${DID_URL}dots/`]: `${SPACE}../other/`
      }
    })
    const space = client.space('s', { didUrl: DID_URL })
    for (const target of [
      spaceUrlFor('other'),
      'did:webvh:QmOther:alice.example/photos/',
      `${DID_URL}elsewhere/`,
      `${DID_URL}dots/`,
      `${SPACE}photos/?versionId=1`,
      `${DID_URL}photos/?versionId=1`
    ]) {
      await expect(
        space.grant({ ...grantOptions, target })
      ).rejects.toBeInstanceOf(ValidationError)
    }
    await expect(
      space.grant({ ...grantOptions, spaceUrl: spaceUrlFor('other') })
    ).rejects.toBeInstanceOf(ValidationError)
    expect(lastDelegate()).toBeUndefined()
  })

  it('refuses a server without `did-url-targets`, before any dereference', async () => {
    const { client, lastDelegate, dereferenced } = didUrlClient({
      advertised: false
    })
    const photos = client.space('s', { didUrl: DID_URL }).collection('photos')
    const refusal = photos.grant(grantOptions)
    await expect(refusal).rejects.toBeInstanceOf(NotSupportedError)
    await expect(refusal).rejects.toThrow(/did-url-targets/)
    expect(dereferenced).toEqual([])
    expect(lastDelegate()).toBeUndefined()
  })

  it('refuses a `didUrl` that does not dereference to the Space', async () => {
    const { client, lastDelegate } = didUrlClient({
      aliases: { [DID_URL]: spaceUrlFor('other') }
    })
    await expect(
      client.space('s', { didUrl: DID_URL }).grant(grantOptions)
    ).rejects.toThrow(/dereferences to/)
    expect(lastDelegate()).toBeUndefined()
  })

  it('refuses a link a longer `PathHandler` maps elsewhere', async () => {
    const { client, lastDelegate } = didUrlClient({
      aliases: { [`${DID_URL}photos/`]: `${SPACE}private/` }
    })
    await expect(
      client
        .space('s', { didUrl: DID_URL })
        .collection('photos')
        .grant(grantOptions)
    ).rejects.toBeInstanceOf(ValidationError)
    expect(lastDelegate()).toBeUndefined()
  })

  it('reports a `didUrl` that cannot be dereferenced', async () => {
    const { client } = didUrlClient()
    await expect(
      client
        .space('s', { didUrl: 'did:webvh:QmUnknown:alice.example/' })
        .grant(grantOptions)
    ).rejects.toBeInstanceOf(TargetDereferenceError)
  })

  it('does not apply `didUrl` under a parent capability', async () => {
    const { client, lastDelegate, dereferenced } = didUrlClient()
    const parent = { id: 'urn:uuid:parent', invocationTarget: SPACE } as never
    const space = client.space('s', { didUrl: DID_URL })
    await space.grant({ ...grantOptions, capability: parent })
    expect(lastDelegate()?.capability).toBe(parent)
    expect(lastDelegate()?.invocationTarget).toBe(SPACE)
    expect(dereferenced).toEqual([])
  })

  describe('re-delegation under a DID-form parent', () => {
    /**
     * A grant in DID URL form on `target`, as a delegate holds it.
     *
     * @param target {string}   the grant's DID URL `invocationTarget`
     * @returns {IZcap}
     */
    function didFormGrant(target: string): IZcap {
      return {
        id: 'urn:uuid:parent',
        controller: 'did:example:alice',
        parentCapability: rootCapabilityId(DID_URL),
        invocationTarget: target,
        allowedAction: ['GET']
      } as unknown as IZcap
    }

    it('names the DID URL of a handle built from the grant', async () => {
      const { client, lastDelegate } = didUrlClient()
      const parent = didFormGrant(`${DID_URL}photos/`)
      const photos = (await client.fromCapability(parent)) as Collection
      await photos.grant(grantOptions)
      expect(lastDelegate()?.capability).toBe(parent)
      expect(lastDelegate()?.invocationTarget).toBe(`${DID_URL}photos/`)

      await photos.resource('cat 1').grant(grantOptions)
      expect(lastDelegate()?.capability).toBe(parent)
      expect(lastDelegate()?.invocationTarget).toBe(`${DID_URL}photos/cat%201`)
    })

    it('names the handle path beneath a grant on the Space', async () => {
      const { client, lastDelegate } = didUrlClient()
      const parent = didFormGrant(DID_URL)
      const space = (await client.fromCapability(parent)) as Space
      await space.grant(grantOptions)
      expect(lastDelegate()?.invocationTarget).toBe(DID_URL)

      await space.collection('photos').resource('r').grant(grantOptions)
      expect(lastDelegate()?.capability).toBe(parent)
      expect(lastDelegate()?.invocationTarget).toBe(`${DID_URL}photos/r`)
    })

    it('translates an explicit https target, and takes a DID URL one as given', async () => {
      const { client, lastDelegate } = didUrlClient({
        aliases: { [`${DID_URL}photos/pic`]: `${SPACE}photos/doc-2` }
      })
      const parent = didFormGrant(`${DID_URL}photos/`)
      const photos = (await client.fromCapability(parent)) as Collection
      await photos.grant({ ...grantOptions, target: `${SPACE}photos/doc-1` })
      expect(lastDelegate()?.invocationTarget).toBe(`${DID_URL}photos/doc-1`)

      await photos.grant({ ...grantOptions, target: `${DID_URL}photos/pic` })
      expect(lastDelegate()?.capability).toBe(parent)
      expect(lastDelegate()?.invocationTarget).toBe(`${DID_URL}photos/pic`)
    })

    it('translates the https target of a `pws.grant` too', async () => {
      const { client, lastDelegate, dereferenced } = didUrlClient()
      const parent = didFormGrant(`${DID_URL}photos/`)
      await client.grant({
        ...grantOptions,
        capability: parent,
        target: `${SPACE}photos/doc-1`
      })
      expect(lastDelegate()?.invocationTarget).toBe(`${DID_URL}photos/doc-1`)

      // With no target the parent's own is kept, and nothing is dereferenced.
      dereferenced.length = 0
      await client.grant({ ...grantOptions, capability: parent })
      expect(lastDelegate()?.invocationTarget).toBeUndefined()
      expect(dereferenced).toEqual([])
    })

    it('joins the path with one separator under an alias parent', async () => {
      // The parent's DID URL has no trailing `/`, and the URL it
      // dereferences to has one.
      const { client, lastDelegate } = didUrlClient({
        aliases: {
          [`${DID_URL}alias`]: `${SPACE}photos/`,
          [`${DID_URL}alias/r`]: `${SPACE}photos/r`
        }
      })
      const parent = didFormGrant(`${DID_URL}alias`)
      await client.grant({
        ...grantOptions,
        capability: parent,
        target: `${SPACE}photos/r`
      })
      expect(lastDelegate()?.capability).toBe(parent)
      expect(lastDelegate()?.invocationTarget).toBe(`${DID_URL}alias/r`)

      // The parent's own URL translates to the parent's own DID URL.
      await client.grant({
        ...grantOptions,
        capability: parent,
        target: `${SPACE}photos/`
      })
      expect(lastDelegate()?.invocationTarget).toBe(`${DID_URL}alias`)
    })

    it('refuses a link a longer `PathHandler` maps elsewhere', async () => {
      const { client, lastDelegate } = didUrlClient({
        aliases: { [`${DID_URL}photos/r`]: `${SPACE}private/r` }
      })
      const photos = (await client.fromCapability(
        didFormGrant(`${DID_URL}photos/`)
      )) as Collection
      const refusal = photos.resource('r').grant(grantOptions)
      await expect(refusal).rejects.toBeInstanceOf(ValidationError)
      await expect(refusal).rejects.toThrow(/dereferences to/)
      expect(lastDelegate()).toBeUndefined()
    })

    it('refuses a target outside the parent, or with a query', async () => {
      const { client, lastDelegate } = didUrlClient({
        aliases: {
          [`${DID_URL}photos/out`]: `${SPACE}albums/a-1`,
          [`${DID_URL}photos/dots`]: `${SPACE}photos/../albums/a-1`
        }
      })
      const photos = (await client.fromCapability(
        didFormGrant(`${DID_URL}photos/`)
      )) as Collection
      for (const target of [
        `${SPACE}albums/`,
        SPACE,
        `${SPACE}photos/../albums/`,
        `${DID_URL}albums/`,
        `${DID_URL}photos-2/`,
        'did:webvh:QmOther:alice.example/photos/r',
        `${DID_URL}photos/out`,
        `${DID_URL}photos/dots`,
        `${SPACE}photos/?versionId=1`,
        `${DID_URL}photos/?versionId=1`
      ]) {
        await expect(
          photos.grant({ ...grantOptions, target }),
          target
        ).rejects.toBeInstanceOf(ValidationError)
      }
      expect(lastDelegate()).toBeUndefined()
    })

    it('keeps the selector of a parent that carries one', async () => {
      const selector = '?versionId=1'
      const { client, lastDelegate } = didUrlClient({
        aliases: {
          [`${DID_URL}photos/${selector}`]: `${SPACE}photos/`,
          [`${DID_URL}photos/doc-1${selector}`]: `${SPACE}photos/doc-1`
        }
      })
      const parent = didFormGrant(`${DID_URL}photos/${selector}`)
      for (const target of [
        `${DID_URL}photos/${selector}`,
        `${DID_URL}photos/doc-1${selector}`
      ]) {
        await client.grant({ ...grantOptions, capability: parent, target })
        expect(lastDelegate()?.capability).toBe(parent)
        expect(lastDelegate()?.invocationTarget).toBe(target)
      }

      // Another selector, no selector, and an https target are refused.
      for (const target of [
        `${DID_URL}photos/doc-1?versionId=2`,
        `${DID_URL}photos/doc-1`,
        `${SPACE}photos/doc-1`
      ]) {
        await expect(
          client.grant({ ...grantOptions, capability: parent, target }),
          target
        ).rejects.toBeInstanceOf(ValidationError)
      }
    })

    it('leaves a parent with no target of its own to the signer', async () => {
      const { client, lastDelegate, dereferenced } = didUrlClient()
      const parent = { id: 'urn:uuid:parent' } as never
      await client.grant({
        ...grantOptions,
        capability: parent,
        target: `${SPACE}photos/`
      })
      expect(lastDelegate()?.capability).toBe(parent)
      expect(lastDelegate()?.invocationTarget).toBe(`${SPACE}photos/`)
      expect(dereferenced).toEqual([])
    })

    it('refuses a server without `did-url-targets`, before signing', async () => {
      const { client, lastDelegate } = didUrlClient({ advertised: false })
      const photos = (await client.fromCapability(
        didFormGrant(`${DID_URL}photos/`)
      )) as Collection
      await expect(photos.grant(grantOptions)).rejects.toBeInstanceOf(
        NotSupportedError
      )
      expect(lastDelegate()).toBeUndefined()
    })
  })

  describe('a Space on a server the client is not configured for', () => {
    const ELSEWHERE = 'https://elsewhere.example'
    const ELSEWHERE_SPACE = spaceUrlFor('s', ELSEWHERE)
    const ELSEWHERE_DID_URL = 'did:webvh:QmElsewhere:bob.example/'
    const aliases = {
      [ELSEWHERE_DID_URL]: ELSEWHERE_SPACE,
      [`${ELSEWHERE_DID_URL}photos/`]: `${ELSEWHERE_SPACE}photos/`,
      [`${ELSEWHERE_DID_URL}photos/r`]: `${ELSEWHERE_SPACE}photos/r`
    }
    const parent = {
      id: 'urn:uuid:parent',
      controller: 'did:example:alice',
      parentCapability: rootCapabilityId(ELSEWHERE_DID_URL),
      invocationTarget: `${ELSEWHERE_DID_URL}photos/`,
      allowedAction: ['GET']
    } as unknown as IZcap

    afterEach(() => {
      vi.unstubAllGlobals()
    })

    /**
     * Stubs the global `fetch` as the server at `ELSEWHERE`. A `HEAD` of any
     * URL beneath it carries the `service` link. A `GET` of the service URL
     * answers its description.
     *
     * @param options {object}
     * @param options.advertised {boolean}   whether that server lists
     *   `did-url-targets`
     * @param [options.unlinked] {string}   a URL beneath it whose `HEAD`
     *   answers 404 with no `service` link
     * @returns {string[]}   the recorded calls, as `METHOD url`
     */
    function stubElsewhere({
      advertised,
      unlinked
    }: {
      advertised: boolean
      unlinked?: string
    }): string[] {
      const calls: string[] = []
      const description = serviceDescriptionFor(ELSEWHERE)
      if (advertised) {
        for (const entry of description.specs[AUTHZ_PROFILE_SPEC_ID] ?? []) {
          entry.features = ['did-url-targets']
        }
      }
      vi.stubGlobal('fetch', async (url: string, init: RequestInit = {}) => {
        const method = init.method ?? 'GET'
        calls.push(`${method} ${url}`)
        if (method === 'HEAD' && url === unlinked) {
          return new Response(null, { status: 404 })
        }
        if (method === 'HEAD' && url.startsWith(`${ELSEWHERE}/`)) {
          return new Response(null, {
            status: 401,
            headers: { link: `<${serviceUrlFor(ELSEWHERE)}>; rel="service"` }
          })
        }
        if (method === 'GET' && url === serviceUrlFor(ELSEWHERE)) {
          return new Response(JSON.stringify(description), {
            status: 200,
            headers: { 'content-type': 'application/json' }
          })
        }
        throw new Error(`unexpected fetch ${method} ${url}`)
      })
      return calls
    }

    it("re-delegates when that server lists the token and the client's own does not", async () => {
      const calls = stubElsewhere({ advertised: true })
      const { client, lastDelegate } = didUrlClient({
        advertised: false,
        aliases
      })
      const photos = (await client.fromCapability(parent)) as Collection
      await photos.grant(grantOptions)
      expect(lastDelegate()?.invocationTarget).toBe(
        `${ELSEWHERE_DID_URL}photos/`
      )
      await photos.resource('r').grant(grantOptions)
      expect(lastDelegate()?.invocationTarget).toBe(
        `${ELSEWHERE_DID_URL}photos/r`
      )
      // One discovery serves both grants.
      expect(calls).toEqual([
        `HEAD ${ELSEWHERE_SPACE}photos/`,
        `GET ${serviceUrlFor(ELSEWHERE)}`
      ])
    })

    it('refuses a re-delegation when that server does not list the token', async () => {
      stubElsewhere({ advertised: false })
      const { client, lastDelegate } = didUrlClient({ aliases })
      const photos = (await client.fromCapability(parent)) as Collection
      const refusal = photos.grant(grantOptions)
      await expect(refusal).rejects.toBeInstanceOf(NotSupportedError)
      await expect(refusal).rejects.toThrow(serviceUrlFor(ELSEWHERE))
      expect(lastDelegate()).toBeUndefined()
    })

    it('checks that server for a grant issued from `spaceAt` with `didUrl`', async () => {
      const calls = stubElsewhere({ advertised: true })
      const { client, lastDelegate } = didUrlClient({
        advertised: false,
        aliases
      })
      const space = client.spaceAt(ELSEWHERE_SPACE, {
        didUrl: ELSEWHERE_DID_URL
      })
      await space.collection('photos').grant(grantOptions)
      expect(lastDelegate()?.capability).toBe(
        rootCapabilityId(ELSEWHERE_DID_URL)
      )
      expect(lastDelegate()?.invocationTarget).toBe(
        `${ELSEWHERE_DID_URL}photos/`
      )
      expect(calls[0]).toBe(`HEAD ${ELSEWHERE_SPACE}`)
    })

    it('refuses to issue from `spaceAt` when that server does not list the token', async () => {
      stubElsewhere({ advertised: false })
      const { client, lastDelegate, dereferenced } = didUrlClient({ aliases })
      const space = client.spaceAt(ELSEWHERE_SPACE, {
        didUrl: ELSEWHERE_DID_URL
      })
      await expect(space.grant(grantOptions)).rejects.toBeInstanceOf(
        NotSupportedError
      )
      expect(dereferenced).toEqual([])
      expect(lastDelegate()).toBeUndefined()
    })

    it('probes the URL it is given after a discovery that failed', async () => {
      const stray = `${ELSEWHERE}/blog/`
      const calls = stubElsewhere({ advertised: true, unlinked: stray })
      const { client, lastDelegate } = didUrlClient({
        advertised: false,
        aliases
      })
      await expect(
        client
          .spaceAt(stray, { didUrl: 'did:webvh:QmStray:bob.example/' })
          .grant(grantOptions)
      ).rejects.toBeInstanceOf(IncompatibleServerError)
      expect(lastDelegate()).toBeUndefined()

      await client
        .spaceAt(ELSEWHERE_SPACE, { didUrl: ELSEWHERE_DID_URL })
        .grant(grantOptions)
      expect(lastDelegate()?.invocationTarget).toBe(ELSEWHERE_DID_URL)
      expect(calls).toEqual([
        `HEAD ${stray}`,
        `HEAD ${ELSEWHERE_SPACE}`,
        `GET ${serviceUrlFor(ELSEWHERE)}`
      ])
    })

    it('discovers that server again after `service({ refresh: true })`', async () => {
      const calls = stubElsewhere({ advertised: true })
      const { client } = didUrlClient({ advertised: false, aliases })
      const space = client.spaceAt(ELSEWHERE_SPACE, {
        didUrl: ELSEWHERE_DID_URL
      })
      await space.grant(grantOptions)
      await space.grant(grantOptions)
      expect(calls).toHaveLength(2)
      // The refresh also discovers the client's own server, which this stub
      // does not answer.
      await expect(client.service({ refresh: true })).rejects.toThrow()
      await space.grant(grantOptions)
      expect(calls.filter(call => call === `HEAD ${ELSEWHERE_SPACE}`)).toEqual([
        `HEAD ${ELSEWHERE_SPACE}`,
        `HEAD ${ELSEWHERE_SPACE}`
      ])
    })
  })

  it('issues https grants from a handle without `didUrl`', async () => {
    const { client, lastDelegate, dereferenced } = didUrlClient()
    await client.space('s').collection('photos').grant(grantOptions)
    expect(lastDelegate()?.capability).toBe(rootCapabilityId(SPACE))
    expect(lastDelegate()?.invocationTarget).toBe(`${SPACE}photos/`)

    await client
      .space('s')
      .collection('photos')
      .resource('r')
      .grant(grantOptions)
    expect(lastDelegate()?.capability).toBe(rootCapabilityId(SPACE))
    expect(lastDelegate()?.invocationTarget).toBe(`${SPACE}photos/r`)
    expect(dereferenced).toEqual([])
  })
})

describe('grants with caveats', () => {
  const SPACE = spaceUrlFor('s')
  const grantOptions = {
    to: 'did:example:bob',
    actions: ['POST' as const, 'PUT' as const, 'DELETE' as const],
    caveats: [OWN_RESOURCES_ONLY_CAVEAT]
  }

  /**
   * A client over a delegate spy whose server lists `zcapCaveats` on its
   * authorization profile entry (left off when `zcapCaveats` is `undefined`)
   * and whose delegated zcaps carry a proof under `cryptosuite`. The zcaps
   * carry the caveats in `caveat`, as ezcap writes them, unless
   * `dropsCaveats` is set.
   *
   * @param [options] {object}
   * @param [options.zcapCaveats] {unknown}
   * @param [options.cryptosuite] {string}
   * @param [options.dropsCaveats] {boolean}
   * @returns {object} { client, lastDelegate }
   */
  function caveatClient(
    options: {
      zcapCaveats?: unknown
      cryptosuite?: string
      dropsCaveats?: boolean
    } = {}
  ): {
    client: PwsClient
    lastDelegate: () => DelegateArgs | undefined
  } {
    // An explicit `undefined` leaves the member off, so no default applies.
    const { zcapCaveats, cryptosuite, dropsCaveats } = {
      zcapCaveats: ['OwnResourcesOnly'],
      cryptosuite: 'eddsa-jcs-2022',
      dropsCaveats: false,
      ...options
    }
    let captured: DelegateArgs | undefined
    const description = serviceDescriptionFor()
    for (const entry of description.specs[AUTHZ_PROFILE_SPEC_ID] ?? []) {
      Object.assign(entry, { zcapCaveats })
    }
    const zcapClient = {
      invocationSigner: { id: 'did:example:alice#key-1' },
      async delegate(args: DelegateArgs) {
        captured = args
        return {
          ...args,
          ...(!dropsCaveats && { caveat: args.caveats }),
          proof: { type: 'DataIntegrityProof', cryptosuite }
        }
      }
    } as unknown as ConstructorParameters<typeof PwsClient>[0]['zcapClient']
    const client = new PwsClient({
      baseServerUrl: baseServerUrlFor(),
      zcapClient,
      serviceDescription: description,
      dereferenceTarget: async ({ invocationTarget }) =>
        `${SPACE}${invocationTarget.slice('did:webvh:QmScid:alice.example/'.length)}`
    })
    return { client, lastDelegate: () => captured }
  }

  it('passes the caveats to the signer at every handle depth', async () => {
    const { client, lastDelegate } = caveatClient()
    const space = client.space('s')
    const collection = space.collection('comments')
    for (const handle of [space, collection, collection.resource('r')]) {
      await handle.grant(grantOptions)
      expect(lastDelegate()?.caveats).toEqual([{ type: 'OwnResourcesOnly' }])
      expect(lastDelegate()?.invocationTarget).toBe(handle.url)
    }
    await client.grant({ ...grantOptions, target: `${SPACE}comments/` })
    expect(lastDelegate()?.caveats).toEqual([{ type: 'OwnResourcesOnly' }])
  })

  it('passes no `caveats` for a grant without the option, or with an empty list', async () => {
    // The server lists no `zcapCaveats`, and neither grant asks about it.
    const { client, lastDelegate } = clientWithDelegateSpy()
    const collection = client.space('s').collection('comments')
    await collection.grant({ to: 'did:example:bob', actions: ['GET'] })
    expect(lastDelegate()).not.toHaveProperty('caveats')
    await collection.grant({
      to: 'did:example:bob',
      actions: ['GET'],
      caveats: []
    })
    expect(lastDelegate()).not.toHaveProperty('caveats')
  })

  it.each([
    ['has no `zcapCaveats`', undefined, /no `zcapCaveats` list/],
    ['lists an empty `zcapCaveats`', [], /does not list it/],
    ['lists other caveat types only', ['SomethingElse'], /does not list it/],
    [
      'carries a malformed `zcapCaveats`',
      'OwnResourcesOnly',
      /no `zcapCaveats` list/
    ]
  ])(
    'refuses to mint when the server %s',
    async (_label, zcapCaveats, message) => {
      const { client, lastDelegate } = caveatClient({ zcapCaveats })
      const refusal = client
        .space('s')
        .collection('comments')
        .grant(grantOptions)
      await expect(refusal).rejects.toBeInstanceOf(CaveatNotSupportedError)
      await expect(refusal).rejects.toBeInstanceOf(NotSupportedError)
      await expect(refusal).rejects.toThrow(message)
      await expect(refusal).rejects.toThrow(/OwnResourcesOnly/)
      expect(lastDelegate()).toBeUndefined()
    }
  )

  it('refuses when one of several caveats is not listed', async () => {
    const { client, lastDelegate } = caveatClient()
    await expect(
      client.space('s').grant({
        ...grantOptions,
        caveats: [OWN_RESOURCES_ONLY_CAVEAT, { type: 'Unheard' }]
      })
    ).rejects.toThrow(/`Unheard`/)
    expect(lastDelegate()).toBeUndefined()
  })

  it('refuses a malformed caveat, before signing', async () => {
    const { client, lastDelegate } = caveatClient()
    for (const caveat of [null, 'OwnResourcesOnly', {}, { type: '' }]) {
      await expect(
        client.space('s').grant({ ...grantOptions, caveats: [caveat as never] })
      ).rejects.toBeInstanceOf(ValidationError)
    }
    expect(lastDelegate()).toBeUndefined()
  })

  it('refuses a sparse `caveats` array, before signing', async () => {
    const { client, lastDelegate } = caveatClient()
    const sparse = new Array<never>(1)
    await expect(
      client.space('s').grant({ ...grantOptions, caveats: sparse })
    ).rejects.toBeInstanceOf(ValidationError)
    const trailingHole = [OWN_RESOURCES_ONLY_CAVEAT]
    trailingHole.length = 2
    await expect(
      client.space('s').grant({ ...grantOptions, caveats: trailingHole })
    ).rejects.toBeInstanceOf(ValidationError)
    expect(lastDelegate()).toBeUndefined()
  })

  it('keeps the caveats given at the call when the caller changes them after', async () => {
    const { client, lastDelegate } = caveatClient()
    const emptied = [{ type: 'OwnResourcesOnly' }]
    const whileEmptied = client
      .space('s')
      .grant({ ...grantOptions, caveats: emptied })
    emptied.length = 0
    const zcap = await whileEmptied
    expect(zcap.caveat).toEqual([{ type: 'OwnResourcesOnly' }])
    expect(lastDelegate()?.caveats).toEqual([{ type: 'OwnResourcesOnly' }])

    const retypedCaveat = { type: 'OwnResourcesOnly' }
    const whileRetyped = client
      .space('s')
      .grant({ ...grantOptions, caveats: [retypedCaveat] })
    retypedCaveat.type = 'Unheard'
    await whileRetyped
    expect(lastDelegate()?.caveats).toEqual([{ type: 'OwnResourcesOnly' }])
  })

  it('refuses `caveats` that is not an array, before signing', async () => {
    const { client, lastDelegate } = caveatClient()
    for (const caveats of [OWN_RESOURCES_ONLY_CAVEAT, 'OwnResourcesOnly', '']) {
      await expect(
        client.space('s').grant({ ...grantOptions, caveats: caveats as never })
      ).rejects.toBeInstanceOf(ValidationError)
    }
    expect(lastDelegate()).toBeUndefined()
  })

  it('asks the server of the parent capability when no target is given', async () => {
    const { client, lastDelegate } = caveatClient()
    const parent = {
      id: 'urn:uuid:parent',
      invocationTarget: `${SPACE}comments/`
    } as unknown as IZcap
    await client.grant({ ...grantOptions, capability: parent })
    expect(lastDelegate()?.caveats).toEqual([{ type: 'OwnResourcesOnly' }])
    expect(lastDelegate()?.capability).toBe(parent)
  })

  it('asks the server a DID URL parent dereferences to', async () => {
    const { client, lastDelegate } = caveatClient()
    const parent = {
      id: 'urn:uuid:parent',
      invocationTarget: 'did:webvh:QmScid:alice.example/comments/'
    } as unknown as IZcap
    await client.grant({ ...grantOptions, capability: parent })
    expect(lastDelegate()?.caveats).toEqual([{ type: 'OwnResourcesOnly' }])
  })

  it('refuses a caveat grant that names no target at all', async () => {
    const { client, lastDelegate } = caveatClient()
    await expect(
      client.grant({
        ...grantOptions,
        capability: { id: 'urn:uuid:parent' } as never
      })
    ).rejects.toBeInstanceOf(ValidationError)
    expect(lastDelegate()).toBeUndefined()
  })

  it.each([[undefined], ['legacy-suite']])(
    'withholds a caveat grant signed with another suite (%s)',
    async cryptosuite => {
      const { client } = caveatClient({ cryptosuite })
      const refusal = client.space('s').grant(grantOptions)
      await expect(refusal).rejects.toBeInstanceOf(NotSupportedError)
      await expect(refusal).rejects.toThrow(/eddsa-jcs-2022/)
    }
  )

  it('withholds a caveat grant the `ZcapClient` signed without its caveats', async () => {
    const { client, lastDelegate } = caveatClient({ dropsCaveats: true })
    const refusal = client.space('s').grant(grantOptions)
    await expect(refusal).rejects.toBeInstanceOf(NotSupportedError)
    await expect(refusal).rejects.toThrow(/without its caveats/)
    expect(lastDelegate()?.caveats).toEqual([{ type: 'OwnResourcesOnly' }])
  })
})
