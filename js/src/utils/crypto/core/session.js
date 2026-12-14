import {CryptoError, decodeBase64Url, encodeBase64Url} from './envelope.js'

const encoder = new TextEncoder()

export async function verifyServerProof({masterKey, sessionId, serverRandom, expiresAt, serverProof}) {
  if (!globalThis.crypto?.subtle) {
    throw new Error('当前环境不支持 Web Crypto')
  }
  const keyBytes = decodeBase64Url(masterKey)
  const key = await globalThis.crypto.subtle.importKey(
    'raw', keyBytes, {name: 'HMAC', hash: 'SHA-256'}, false, ['sign'])
  const input = encoder.encode(`EC1:SESSION|${sessionId}|${serverRandom}|${expiresAt}`)
  const expected = new Uint8Array(await globalThis.crypto.subtle.sign('HMAC', key, input))
  const actual = decodeBase64Url(serverProof)
  keyBytes.fill(0)
  if (expected.length !== actual.length) {
    return false
  }
  let difference = 0
  for (let index = 0; index < expected.length; index++) {
    difference |= expected[index] ^ actual[index]
  }
  return difference === 0
}

export async function verifyPublicKeyFingerprint(publicKeyPem, expectedFingerprint) {
  if (!globalThis.crypto?.subtle) {
    throw new Error('当前环境不支持 Web Crypto')
  }
  if (typeof publicKeyPem !== 'string' || typeof expectedFingerprint !== 'string') {
    throw new CryptoError('CRYPTO_FINGERPRINT_MISMATCH', '加密公钥指纹校验失败')
  }
  const normalized = publicKeyPem
    .replace('-----BEGIN PUBLIC KEY-----', '')
    .replace('-----END PUBLIC KEY-----', '')
    .replace(/\s+/g, '')
  let der
  try {
    der = Uint8Array.from(atob(normalized), character => character.charCodeAt(0))
  } catch {
    throw new CryptoError('CRYPTO_FINGERPRINT_MISMATCH', '加密公钥指纹校验失败')
  }
  const digest = new Uint8Array(await globalThis.crypto.subtle.digest('SHA-256', der))
  const actualFingerprint = 'SHA-256:' + encodeBase64Url(digest)
  if (actualFingerprint !== expectedFingerprint) {
    throw new CryptoError('CRYPTO_FINGERPRINT_MISMATCH', '加密公钥指纹校验失败')
  }
}
