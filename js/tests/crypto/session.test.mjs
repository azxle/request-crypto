import test from 'node:test'
import assert from 'node:assert/strict'
import {createHmac} from 'node:crypto'
import {readFileSync} from 'node:fs'
import {verifyServerProof} from '../../src/utils/crypto/core/session.js'

const vectors = JSON.parse(readFileSync(new URL('../fixtures/crypto-vectors-v1.json', import.meta.url), 'utf8'))

test('serverProof 使用 HMAC-SHA256 并拒绝篡改', async () => {
  const input = {
    masterKey: vectors.masterKey,
    sessionId: 'session-1',
    serverRandom: vectors.serverRandom,
    expiresAt: 1795498500
  }
  const proof = createHmac('sha256', Buffer.from(input.masterKey, 'base64url'))
    .update(`EC1:SESSION|${input.sessionId}|${input.serverRandom}|${input.expiresAt}`)
    .digest('base64url')

  assert.equal(await verifyServerProof({...input, serverProof: proof}), true)
  assert.equal(await verifyServerProof({...input, serverProof: proof.slice(0, -1) + (proof.endsWith('A') ? 'B' : 'A')}), false)
  assert.equal(await verifyServerProof({...input, expiresAt: input.expiresAt + 1, serverProof: proof}), false)
})
