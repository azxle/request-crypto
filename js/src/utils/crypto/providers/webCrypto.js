import {CryptoUnsupportedError, defaultCsprng} from '../core/csprng.js'
import {decodeBase64Url, encodeBase64Url} from '../core/envelope.js'

const encoder = new TextEncoder()

export function webCryptoAdapter(random = defaultCsprng) {
  return {
    name: 'webcrypto',
    random,
    importKey,
    encrypt,
    decrypt,
    wrapKey,
    unwrapKey
  }
}

async function importKey(key, usages = ['encrypt', 'decrypt']) {
  const subtle = requireSubtle()
  if (isCryptoKey(key)) {
    return key
  }
  return subtle.importKey('raw', toBytes(key), 'AES-GCM', false, usages)
}

async function encrypt({plaintext, key, iv, aad}) {
  const subtle = requireSubtle()
  const cryptoKey = await importKey(key, ['encrypt'])
  const combined = new Uint8Array(await subtle.encrypt({
    name: 'AES-GCM',
    iv: toBytes(iv),
    additionalData: encoder.encode(aad)
  }, cryptoKey, toBytes(plaintext)))
  const tagLength = 16
  return {
    ciphertext: encodeBase64Url(combined.subarray(0, combined.length - tagLength)),
    tag: encodeBase64Url(combined.subarray(combined.length - tagLength))
  }
}

async function decrypt({ciphertext, tag, key, iv, aad}) {
  const subtle = requireSubtle()
  const cryptoKey = await importKey(key, ['decrypt'])
  const encrypted = new Uint8Array(toBytes(ciphertext).length + toBytes(tag).length)
  encrypted.set(toBytes(ciphertext))
  encrypted.set(toBytes(tag), toBytes(ciphertext).length)
  const plaintext = await subtle.decrypt({
    name: 'AES-GCM',
    iv: toBytes(iv),
    additionalData: encoder.encode(aad)
  }, cryptoKey, encrypted)
  return encodeBase64Url(plaintext)
}

async function wrapKey(masterKey, publicKeyPem) {
  const subtle = requireSubtle()
  const publicKey = await subtle.importKey('spki', decodePem(publicKeyPem, 'PUBLIC KEY'), {
    name: 'RSA-OAEP',
    hash: 'SHA-256'
  }, false, ['wrapKey'])
  const keyToWrap = await subtle.importKey('raw', toBytes(masterKey), 'AES-GCM', true, ['encrypt', 'decrypt'])
  return encodeBase64Url(await subtle.wrapKey('raw', keyToWrap, publicKey, {name: 'RSA-OAEP'}))
}

async function unwrapKey(wrappedKey, privateKeyPem) {
  const subtle = requireSubtle()
  const privateKey = await subtle.importKey('pkcs8', decodePem(privateKeyPem, 'PRIVATE KEY'), {
    name: 'RSA-OAEP',
    hash: 'SHA-256'
  }, false, ['unwrapKey'])
  const unwrapped = await subtle.unwrapKey('raw', toBytes(wrappedKey), privateKey, {name: 'RSA-OAEP'}, {
    name: 'AES-GCM',
    length: 256
  }, true, ['encrypt', 'decrypt'])
  return encodeBase64Url(await subtle.exportKey('raw', unwrapped))
}

function isCryptoKey(value) {
  return value !== null && typeof value === 'object'
    && typeof value.type === 'string' && value.algorithm?.name === 'AES-GCM'
    && Array.isArray(value.usages)
}

function requireSubtle() {
  if (!globalThis.crypto?.subtle) {
    throw new CryptoUnsupportedError('当前环境不支持 Web Crypto')
  }
  return globalThis.crypto.subtle
}

function toBytes(value) {
  if (typeof value === 'string') {
    return decodeBase64Url(value)
  }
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

function decodePem(pem, label) {
  if (typeof pem !== 'string') {
    throw new TypeError('PEM 内容无效')
  }
  const normalized = pem.replace(`-----BEGIN ${label}-----`, '')
    .replace(`-----END ${label}-----`, '')
    .replace(/\s+/g, '')
  return Uint8Array.from(atob(normalized), character => character.charCodeAt(0))
}
