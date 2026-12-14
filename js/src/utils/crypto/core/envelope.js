export const VERSION = 1
export const ALGORITHM = 'AES-256-GCM+RSA-OAEP-256+HKDF-SHA256'

export class CryptoError extends Error {
  constructor(code, message) {
    super(message)
    this.name = 'CryptoError'
    this.code = code
  }
}

export function encodeBase64Url(value) {
  const bytes = toBytes(value)
  let binary = ''
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000))
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '')
}

export function decodeBase64Url(value) {
  if (typeof value !== 'string' || value.includes('=') || !/^[A-Za-z0-9_-]*$/.test(value)) {
    throw new CryptoError('CRYPTO_UNSUPPORTED', 'Base64URL 编码无效')
  }
  const padded = value.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - value.length % 4) % 4)
  let binary
  try {
    binary = atob(padded)
  } catch {
    throw new CryptoError('CRYPTO_UNSUPPORTED', 'Base64URL 编码无效')
  }
  const bytes = new Uint8Array(binary.length)
  for (let index = 0; index < binary.length; index++) {
    bytes[index] = binary.charCodeAt(index)
  }
  return bytes
}

export function requestAad({method, path, sessionId, ts, nonce}) {
  return `EC1|REQUEST|${method}|${path}|${sessionId}|${ts}|${nonce}`
}

export function responseAad({method, path, sessionId, ts, nonce}) {
  return `EC1|RESPONSE|${method}|${path}|${sessionId}|${ts}|${nonce}`
}

export function buildRequestPayload(query, body) {
  return {
    query: normalizeQuery(query),
    body: normalizeBody(body)
  }
}

export function serializeRequestPayload(payload) {
  return JSON.stringify(payload)
}

export function parseRequestPayload(value) {
  let parsed
  try {
    parsed = JSON.parse(value)
  } catch {
    throw new CryptoError('CRYPTO_UNSUPPORTED', '请求载荷不是有效 JSON')
  }
  if (!isPlainObject(parsed) || !Object.hasOwn(parsed, 'query') || !Object.hasOwn(parsed, 'body')) {
    throw new CryptoError('CRYPTO_UNSUPPORTED', '请求载荷结构无效')
  }
  return {
    query: normalizeQuery(parsed.query),
    body: parsed.body
  }
}

export function validateEnvelope(envelope) {
  if (!isPlainObject(envelope) || envelope.v !== VERSION) {
    throw new CryptoError('CRYPTO_UNSUPPORTED', '加密协议版本不支持')
  }
  if (envelope.alg !== ALGORITHM) {
    throw new CryptoError('CRYPTO_UNSUPPORTED', '加密算法不支持')
  }
  if (typeof envelope.sessionId !== 'string' || envelope.sessionId.trim() === '') {
    throw new CryptoError('CRYPTO_UNSUPPORTED', '加密会话标识无效')
  }
  if (!Number.isSafeInteger(envelope.ts)) {
    throw new CryptoError('CRYPTO_TIMESTAMP_INVALID', '请求时间戳无效')
  }
  if (decodeBase64Url(envelope.nonce).length !== 12) {
    throw new CryptoError('CRYPTO_UNSUPPORTED', 'nonce 长度无效')
  }
  if (decodeBase64Url(envelope.iv).length !== 12) {
    throw new CryptoError('CRYPTO_UNSUPPORTED', 'IV 长度无效')
  }
  if (decodeBase64Url(envelope.tag).length !== 16) {
    throw new CryptoError('CRYPTO_UNSUPPORTED', 'tag 长度无效')
  }
  if (typeof envelope.ciphertext !== 'string') {
    throw new CryptoError('CRYPTO_UNSUPPORTED', '密文格式无效')
  }
  return envelope
}

function normalizeQuery(query) {
  if (query == null) {
    return {}
  }
  if (!isPlainObject(query)) {
    throw new TypeError('query 必须是普通对象')
  }
  const result = {}
  for (const [key, value] of Object.entries(query)) {
    if (value == null || value === '') {
      continue
    }
    if (Array.isArray(value)) {
      result[key] = value.filter(item => item != null && item !== '').map(toScalar)
    } else if (isPlainObject(value)) {
      for (const [subKey, subValue] of Object.entries(value)) {
        if (subValue == null || subValue === '') {
          continue
        }
        if (isPlainObject(subValue) || Array.isArray(subValue)) {
          throw new TypeError('query 仅支持一层嵌套对象')
        }
        result[`${key}[${subKey}]`] = toScalar(subValue)
      }
    } else {
      result[key] = toScalar(value)
    }
  }
  return result
}

function normalizeBody(body) {
  if (body === undefined) {
    return null
  }
  if (typeof body === 'function' || typeof body === 'symbol' || typeof body === 'bigint') {
    throw new TypeError('body 必须是可序列化 JSON 值')
  }
  let serialized
  try {
    serialized = JSON.stringify(body)
  } catch (error) {
    if (error instanceof TypeError && /circular|cyclic/i.test(error.message)) {
      throw new TypeError('body 不能包含循环引用')
    }
    throw error
  }
  if (serialized === undefined) {
    throw new TypeError('body 必须是可序列化 JSON 值')
  }
  return JSON.parse(serialized)
}

function toScalar(value) {
  if (value == null || value === '') {
    return ''
  }
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    return String(value)
  }
  throw new TypeError('query 值必须是标量')
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
}

function toBytes(value) {
  if (value instanceof Uint8Array) {
    return value
  }
  if (value instanceof ArrayBuffer) {
    return new Uint8Array(value)
  }
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
  }
  throw new TypeError('需要字节数组')
}
