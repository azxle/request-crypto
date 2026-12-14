import test from 'node:test'
import assert from 'node:assert/strict'
import {CryptoUnsupportedError, defaultCsprng, hasSecureRandom} from '../../src/utils/crypto/core/csprng.js'

test('CSPRNG 返回指定长度且每次不同', () => {
  assert.equal(hasSecureRandom(), true)
  const first = defaultCsprng(32)
  const second = defaultCsprng(32)

  assert.equal(first.length, 32)
  assert.equal(second.length, 32)
  assert.notDeepEqual(first, second)
})

test('缺少 Web Crypto 时拒绝降级', () => {
  const original = globalThis.crypto
  try {
    Object.defineProperty(globalThis, 'crypto', {value: undefined, configurable: true})
    assert.equal(hasSecureRandom(), false)
    assert.throws(() => defaultCsprng(16), CryptoUnsupportedError)
  } finally {
    Object.defineProperty(globalThis, 'crypto', {value: original, configurable: true})
  }
})
