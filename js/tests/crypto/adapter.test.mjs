import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {createCryptoAdapter, decryptJson, encryptRequestPayload} from '../../src/utils/crypto/core/adapter.js'
import {validateEnvelope} from '../../src/utils/crypto/core/envelope.js'

const vectors = JSON.parse(readFileSync(new URL('../fixtures/crypto-vectors-v1.json', import.meta.url), 'utf8'))
const session = {
  sessionId: 'session-1',
  c2sKey: vectors.c2sKey,
  s2cKey: vectors.s2cKey
}

test('adapter 默认选择 Web Crypto 并可强制 forge', async () => {
  assert.equal((await createCryptoAdapter()).name, 'webcrypto')
  assert.equal((await createCryptoAdapter({provider: 'forge'})).name, 'forge')
})

test('请求信封加密后可由同一 adapter 解密', async () => {
  const adapter = await createCryptoAdapter({provider: 'webcrypto'})
  const envelope = await encryptRequestPayload(adapter, session, 'POST', '/api/users', {}, {
    name: 'alice'
  })

  validateEnvelope(envelope)
  assert.equal(envelope.sessionId, session.sessionId)
  assert.deepEqual(await decryptJson(adapter, session, 'POST', '/api/users', envelope), {
    query: {},
    body: {name: 'alice'}
  })
})

test('forge adapter 可解密统一请求载荷', async () => {
  const adapter = await createCryptoAdapter({provider: 'forge'})
  const envelope = await encryptRequestPayload(adapter, session, 'GET', '/api/users/list', {
    pageNum: 1,
    pageSize: 10
  }, null)

  assert.deepEqual(await decryptJson(adapter, session, 'GET', '/api/users/list', envelope), {
    query: {pageNum: '1', pageSize: '10'},
    body: null
  })
})
