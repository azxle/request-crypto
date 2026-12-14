import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {derive} from '../../src/utils/crypto/core/hkdf.js'

const vectors = JSON.parse(readFileSync(new URL('../fixtures/crypto-vectors-v1.json', import.meta.url), 'utf8'))

test('HKDF-SHA256 派生结果与 Java 固定向量一致', async () => {
  const keys = await derive(vectors.masterKey, vectors.clientRandom, vectors.serverRandom)

  assert.equal(keys.c2sKey, vectors.c2sKey)
  assert.equal(keys.s2cKey, vectors.s2cKey)
  assert.notEqual(keys.c2sKey, keys.s2cKey)
})

test('任一随机数变化都会改变派生密钥', async () => {
  const original = await derive(vectors.masterKey, vectors.clientRandom, vectors.serverRandom)
  const changed = await derive(vectors.masterKey, vectors.clientRandom, encode(vectors.serverRandom, 1))

  assert.notEqual(changed.c2sKey, original.c2sKey)
  assert.notEqual(changed.s2cKey, original.s2cKey)
})

function encode(value, delta) {
  const bytes = Buffer.from(value, 'base64url')
  bytes[0] ^= delta
  return bytes.toString('base64url')
}
