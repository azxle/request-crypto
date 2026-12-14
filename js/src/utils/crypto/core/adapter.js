import {defaultCsprng} from './csprng.js'
import {
  ALGORITHM,
  VERSION,
  buildRequestPayload,
  decodeBase64Url,
  encodeBase64Url,
  parseRequestPayload,
  requestAad,
  responseAad,
  serializeRequestPayload,
  validateEnvelope
} from './envelope.js'
import {webCryptoAdapter} from '../providers/webCrypto.js'

const encoder = new TextEncoder()
const decoder = new TextDecoder()

export async function createCryptoAdapter(options = {}) {
  const random = options.random ?? defaultCsprng
  if (options.provider === 'forge') {
    const {forgeAdapter} = await import('../providers/forge.js')
    return forgeAdapter(random)
  }
  if (options.provider === 'webcrypto' || globalThis.crypto?.subtle) {
    return webCryptoAdapter(random)
  }
  const {forgeAdapter} = await import('../providers/forge.js')
  return forgeAdapter(random)
}

export async function encryptRequestPayload(adapter, session, method, path, query, body, options = {}) {
  const payload = serializeRequestPayload(buildRequestPayload(query, body))
  const ts = options.ts ?? Math.floor(Date.now() / 1000)
  const nonce = options.nonce ?? encodeBase64Url(adapter.random(12))
  const iv = options.iv ?? encodeBase64Url(adapter.random(12))
  const aad = requestAad({method, path, sessionId: session.sessionId, ts, nonce})
  const encrypted = await adapter.encrypt({
    plaintext: encodeBase64Url(encoder.encode(payload)),
    key: session.c2sKey,
    iv,
    aad
  })
  return {
    v: VERSION,
    alg: ALGORITHM,
    sessionId: session.sessionId,
    ts,
    nonce,
    iv,
    ciphertext: encrypted.ciphertext,
    tag: encrypted.tag
  }
}

export async function decryptJson(adapter, session, method, path, envelope) {
  validateEnvelope(envelope)
  if (envelope.sessionId !== session.sessionId) {
    throw new Error('加密会话不匹配')
  }
  const aad = requestAad({
    method,
    path,
    sessionId: session.sessionId,
    ts: envelope.ts,
    nonce: envelope.nonce
  })
  const plaintext = await adapter.decrypt({
    ciphertext: envelope.ciphertext,
    tag: envelope.tag,
    key: session.c2sKey,
    iv: envelope.iv,
    aad
  })
  return parseRequestPayload(decoder.decode(decodeBase64Url(plaintext)))
}

/**
 * 解密服务端 CryptoResponseBodyAdvice 产出的响应信封。
 * 响应明文是业务返回值序列化后的整段 JSON（非 {query,body} 请求载荷），故用 responseAad + s2cKey，
 * 解出后直接 JSON.parse，不做请求侧的 parseRequestPayload。
 */
export async function decryptResponseEnvelope(adapter, session, method, path, envelope) {
  validateEnvelope(envelope)
  if (envelope.sessionId !== session.sessionId) {
    throw new Error('加密会话不匹配')
  }
  const aad = responseAad({
    method,
    path,
    sessionId: session.sessionId,
    ts: envelope.ts,
    nonce: envelope.nonce
  })
  const plaintext = await adapter.decrypt({
    ciphertext: envelope.ciphertext,
    tag: envelope.tag,
    key: session.s2cKey,
    iv: envelope.iv,
    aad
  })
  return JSON.parse(decoder.decode(decodeBase64Url(plaintext)))
}
