import {CryptoError, encodeBase64Url} from './envelope.js'
import {derive} from './hkdf.js'
import {verifyServerProof, verifyPublicKeyFingerprint} from './session.js'

function unwrapResult(payload) {
  if (payload == null || typeof payload !== 'object' || !('code' in payload)) {
    throw new CryptoError('CRYPTO_HANDSHAKE_FAILED', '握手响应结构无效')
  }
  if (payload.code !== 0) {
    throw new CryptoError('CRYPTO_HANDSHAKE_FAILED', payload.msg || '握手失败')
  }
  return payload.data
}

async function readJson(response) {
  if (!response.ok) {
    throw new CryptoError('CRYPTO_HANDSHAKE_FAILED', `握手请求失败: HTTP ${response.status}`)
  }
  return response.json()
}

/**
 * 与服务端 /crypto/bootstrap 与 /crypto/session 完成明文握手，建立加密会话。
 * 返回仅含方向密钥与会话标识的对象（不保留 masterKey）；校验公钥指纹与服务端会话证明。
 *
 * @param {object} options
 * @param {function} [options.fetchImpl] 注入的 fetch（默认 globalThis.fetch）
 * @param {string} [options.baseUrl] 后端根地址
 * @param {object} options.adapter 已创建的 crypto adapter（含 random/wrapKey）
 * @param {string} [options.bootstrapPath]
 * @param {string} [options.sessionPath]
 * @param {boolean} [options.verifyFingerprint] 是否校验公钥指纹
 */
export async function establishSession(options) {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch
  if (typeof fetchImpl !== 'function') {
    throw new CryptoError('CRYPTO_UNSUPPORTED', '当前环境不支持 fetch，无法完成握手')
  }
  const adapter = options.adapter
  if (!adapter) {
    throw new CryptoError('CRYPTO_UNSUPPORTED', '握手需要 crypto adapter')
  }
  const baseUrl = options.baseUrl ?? ''
  const bootstrapPath = options.bootstrapPath ?? '/crypto/bootstrap'
  const sessionPath = options.sessionPath ?? '/crypto/session'
  const verifyFingerprint = options.verifyFingerprint !== false

  const bootstrap = unwrapResult(await readJson(await fetchImpl(baseUrl + bootstrapPath, {method: 'GET'})))
  if (!bootstrap.publicKeyPem || !bootstrap.keyId) {
    throw new CryptoError('CRYPTO_HANDSHAKE_FAILED', 'bootstrap 响应缺少公钥或 keyId')
  }
  if (verifyFingerprint) {
    await verifyPublicKeyFingerprint(bootstrap.publicKeyPem, bootstrap.fingerprint)
  }

  const masterKeyBytes = adapter.random(32)
  const clientRandomBytes = adapter.random(32)
  const masterKey = encodeBase64Url(masterKeyBytes)
  const clientRandom = encodeBase64Url(clientRandomBytes)
  // adapter.wrapKey 收发均为 base64url 字符串（provider 内部再解码为字节）
  const wrappedKey = await adapter.wrapKey(masterKey, bootstrap.publicKeyPem)
  masterKeyBytes.fill(0)

  const sessionData = unwrapResult(await readJson(await fetchImpl(baseUrl + sessionPath, {
    method: 'POST',
    headers: {'content-type': 'application/json'},
    body: JSON.stringify({keyId: bootstrap.keyId, clientRandom, wrappedKey})
  })))

  const proofValid = await verifyServerProof({
    masterKey,
    sessionId: sessionData.sessionId,
    serverRandom: sessionData.serverRandom,
    expiresAt: sessionData.expiresAt,
    serverProof: sessionData.serverProof
  })
  if (!proofValid) {
    throw new CryptoError('CRYPTO_HANDSHAKE_FAILED', '服务端会话证明校验失败')
  }

  const keys = await derive(masterKey, clientRandom, sessionData.serverRandom)
  return {
    sessionId: sessionData.sessionId,
    keyId: bootstrap.keyId,
    c2sKey: keys.c2sKey,
    s2cKey: keys.s2cKey,
    expiresAt: sessionData.expiresAt
  }
}
