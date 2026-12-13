/*!
 * Copyright (c) 2026 Interop Alliance. All rights reserved.
 */
/**
 * Integration test: a grant that carries the `OwnResourcesOnly` caveat,
 * against a live PWS server. A guest of a shared Collection creates a
 * Resource, then reads, edits and deletes it, and is refused another guest's
 * Resource. A capability the guest delegates beneath its grant carries no
 * caveat of its own and is bound by the guest's.
 *
 * Requires a running server: set `TEST_SERVER_URL`. The suite skips when it is
 * unset, so a bare `pnpm test:integration` (no server) is not a failure.
 */
import { describe, it, beforeAll, afterAll, expect } from 'vitest'

import {
  AUTHZ_PROFILE_SPEC_ID,
  NotFoundError,
  OWN_RESOURCES_ONLY_CAVEAT
} from '../../src/index.js'
import type {
  ActionInput,
  Collection,
  IDelegatedZcap,
  PwsClient,
  Space
} from '../../src/index.js'
import { freshPwsClient } from '../helpers/liveClient.js'

const baseServerUrl = process.env.TEST_SERVER_URL
const describeLive = baseServerUrl ? describe : describe.skip

describeLive('a grant with the OwnResourcesOnly caveat (live server)', () => {
  const actions: ActionInput[] = ['GET', 'POST', 'PUT', 'DELETE']
  const expires = new Date(Date.now() + 60 * 60 * 1000)
  let alice: PwsClient
  let bob: PwsClient
  let carol: PwsClient
  let space: Space
  let comments: Collection
  let bobZcap: IDelegatedZcap
  let bobComments: Collection
  let carolComments: Collection
  let bobId: string
  let carolId: string

  /**
   * The `comments` Collection as `pws` reaches it under `capability`.
   *
   * @param pws {PwsClient}
   * @param capability {IDelegatedZcap}
   * @returns {Collection}
   */
  function guestHandle(pws: PwsClient, capability: IDelegatedZcap): Collection {
    return pws.spaceAt(space.url).collection('comments', { capability })
  }

  beforeAll(async () => {
    alice = await freshPwsClient()
    bob = await freshPwsClient()
    carol = await freshPwsClient()
    space = await alice.createSpace({ name: 'Own Resources Only Integration' })
    comments = await space.createCollection({
      id: 'comments',
      name: 'Comments'
    })
    const guestGrant = {
      actions,
      expires,
      caveats: [OWN_RESOURCES_ONLY_CAVEAT]
    }
    bobZcap = await comments.grant({ to: bob.controllerDid, ...guestGrant })
    const carolZcap = await comments.grant({
      to: carol.controllerDid,
      ...guestGrant
    })
    bobComments = guestHandle(bob, bobZcap)
    carolComments = guestHandle(carol, carolZcap)
    bobId = (await bobComments.add({ text: 'from bob' })).id
    carolId = (await carolComments.add({ text: 'from carol' })).id
  })

  afterAll(async () => {
    try {
      await space.delete()
    } catch {
      /* best-effort cleanup */
    }
  })

  it('the server lists the caveat, and the grant carries it', async () => {
    const info = await alice.service()
    expect(info.entries[AUTHZ_PROFILE_SPEC_ID].zcapCaveats).toContain(
      'OwnResourcesOnly'
    )
    expect(bobZcap.caveat).toEqual([{ type: 'OwnResourcesOnly' }])
  })

  it('a guest reads, edits and deletes the Resource it created', async () => {
    const { id } = await bobComments.add({ text: 'draft' })
    expect(await bobComments.get(id)).toEqual({ text: 'draft' })
    await bobComments.put(id, { text: 'edited' })
    expect(await bobComments.get(id)).toEqual({ text: 'edited' })
    await bobComments.resource(id).delete()
    expect(await comments.get(id)).toBeNull()
  })

  it("a guest is refused another guest's Resource", async () => {
    // A read answers the masked not-found, which the handle reads as absent.
    expect(await bobComments.get(carolId)).toBeNull()
    await expect(
      bobComments.put(carolId, { text: 'overwritten' })
    ).rejects.toBeInstanceOf(NotFoundError)
    // `delete()` reads the masked not-found as already gone, so the refusal
    // does not throw. The Resource is still there.
    await bobComments.resource(carolId).delete()
    expect(await comments.get(carolId)).toEqual({ text: 'from carol' })
  })

  it('a guest lists only the Resources it created', async () => {
    const listed = await bobComments.list()
    expect(listed?.items.map(item => item.id)).toEqual([bobId])
    const all = await comments.list()
    expect(all?.items.map(item => item.id).sort()).toEqual(
      [bobId, carolId].sort()
    )
  })

  it('a re-delegation beneath the grant states no caveat and is bound by it', async () => {
    const agent = await freshPwsClient()
    const agentZcap = await bobComments.grant({
      to: agent.controllerDid,
      actions,
      expires
    })
    expect(agentZcap).not.toHaveProperty('caveat')
    const agentComments = guestHandle(agent, agentZcap)

    // The agent acts as bob, the controller of the capability that carries
    // the caveat, so it reaches bob's Resource and not carol's.
    expect(await agentComments.get(bobId)).toEqual({ text: 'from bob' })
    expect(await agentComments.get(carolId)).toBeNull()
    await expect(
      agentComments.put(carolId, { text: 'overwritten' })
    ).rejects.toBeInstanceOf(NotFoundError)
    expect(await comments.get(carolId)).toEqual({ text: 'from carol' })
  })
})
