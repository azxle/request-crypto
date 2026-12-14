import test from 'node:test'
import assert from 'node:assert/strict'
import {
  ALGORITHM,
  buildRequestPayload,
  decodeBase64Url,
  encodeBase64Url,
  parseRequestPayload,
  requestAad,
  responseAad,
  serializeRequestPayload,
  validateEnvelope
} from '../../src/utils/crypto/core/envelope.js'

test('Base64URL 编码解码往返且不产生 padding', () => {
  const bytes = new Uint8Array([0, 1, 2, 253, 254, 255])
  const encoded = encodeBase64Url(bytes)

  assert.equal(encoded.includes('='), false)
  assert.deepEqual(decodeBase64Url(encoded), bytes)
  assert.throws(() => decodeBase64Url('AA=='), /Base64URL/)
})

test('请求与响应 AAD 使用固定方向标识', () => {
  const input = {method: 'POST', path: '/api/users', sessionId: 'session-1', ts: 1795497600, nonce: 'nonce'}

  assert.equal(requestAad(input), 'EC1|REQUEST|POST|/api/users|session-1|1795497600|nonce')
  assert.equal(responseAad(input), 'EC1|RESPONSE|POST|/api/users|session-1|1795497600|nonce')
})

test('统一请求载荷会扁平化查询参数并保留多值', () => {
  const payload = buildRequestPayload({
    pageNum: 1,
    enabled: true,
    empty: '',
    missing: null,
    filter: {status: 'active', owner: 7},
    ids: ['1', 2]
  }, {name: 'alice'})

  assert.deepEqual(payload, {
    query: {
      pageNum: '1',
      enabled: 'true',
      'filter[status]': 'active',
      'filter[owner]': '7',
      ids: ['1', '2']
    },
    body: {name: 'alice'}
  })
})

test('空 body 归一为 null 并拒绝函数与循环引用', () => {
  assert.deepEqual(buildRequestPayload({}, undefined), {query: {}, body: null})
  assert.throws(() => buildRequestPayload({}, () => 'invalid'), /body/i)
  const cyclic = {}
  cyclic.self = cyclic
  assert.throws(() => buildRequestPayload({}, cyclic), /循环引用/)
})

test('请求载荷序列化与解析保持 UTF-8 JSON 语义', () => {
  const payload = buildRequestPayload({pageNum: 1}, {name: 'Alice'})
  const serialized = serializeRequestPayload(payload)

  assert.deepEqual(parseRequestPayload(serialized), payload)
  assert.throws(() => parseRequestPayload('[]'), /载荷/)
})

test('信封校验拒绝版本、算法和长度错误', () => {
  const envelope = {
    v: 1,
    alg: ALGORITHM,
    sessionId: 'session-1',
    ts: 1795497600,
    nonce: encodeBase64Url(new Uint8Array(12)),
    iv: encodeBase64Url(new Uint8Array(12)),
    ciphertext: encodeBase64Url(new Uint8Array([1, 2, 3])),
    tag: encodeBase64Url(new Uint8Array(16))
  }

  assert.equal(validateEnvelope(envelope), envelope)
  assert.throws(() => validateEnvelope({...envelope, v: 2}), /版本/)
  assert.throws(() => validateEnvelope({...envelope, alg: 'other'}), /算法/)
  assert.throws(() => validateEnvelope({...envelope, nonce: encodeBase64Url(new Uint8Array(11))}), /nonce/i)
  assert.throws(() => validateEnvelope({...envelope, iv: encodeBase64Url(new Uint8Array(11))}), /iv/i)
  assert.throws(() => validateEnvelope({...envelope, tag: encodeBase64Url(new Uint8Array(15))}), /tag/i)
})
