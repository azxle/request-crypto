import forge from 'node-forge'
import {defaultCsprng} from '../core/csprng.js'
import {decodeBase64Url, encodeBase64Url} from '../core/envelope.js'

const encoder = new TextEncoder()

export function forgeAdapter(random = defaultCsprng) {
  return {
    name: 'forge',
    random,
    importKey,
    encrypt,
    decrypt,
    wrapKey,
    unwrapKey
  }
}

function importKey(key) {
  return key
}

async function encrypt({plaintext, key, iv, aad}) {
  const keyBytes = toBytes(key)
  const ivBytes = toBytes(iv)
  if (keyBytes.length !== 32 || ivBytes.length !== 12) {
    throw new TypeError('AES-256-GCM 需要 32 字节密钥和 12 字节 IV')
  }
  const cipher = forge.cipher.createCipher('AES-GCM', Array.from(keyBytes))
  cipher.start({
    iv: binaryString(ivBytes),
    additionalData: binaryString(encoder.encode(aad)),
    tagLength: 128
  })
  cipher.update(forge.util.createBuffer(binaryString(toBytes(plaintext))))
  if (!cipher.finish()) {
    throw new Error('AES-GCM 加密失败')
  }
  return {
    ciphertext: encodeBase64Url(binaryToBytes(cipher.output.getBytes())),
    tag: encodeBase64Url(binaryToBytes(cipher.mode.tag.getBytes()))
  }
}

async function decrypt({ciphertext, tag, key, iv, aad}) {
  const keyBytes = toBytes(key)
  const ivBytes = toBytes(iv)
  const tagBytes = toBytes(tag)
  if (keyBytes.length !== 32 || ivBytes.length !== 12 || tagBytes.length !== 16) {
    throw new TypeError('AES-GCM 参数长度无效')
  }
  const decipher = forge.cipher.createDecipher('AES-GCM', Array.from(keyBytes))
  decipher.start({
    iv: binaryString(ivBytes),
    additionalData: binaryString(encoder.encode(aad)),
    tagLength: 128,
    tag: binaryString(tagBytes)
  })
  decipher.update(forge.util.createBuffer(binaryString(toBytes(ciphertext))))
  if (!decipher.finish()) {
    throw new Error('AES-GCM tag 校验失败')
  }
  return encodeBase64Url(binaryToBytes(decipher.output.getBytes()))
}

async function wrapKey(masterKey, publicKeyPem) {
  const publicKey = forge.pki.publicKeyFromPem(publicKeyPem)
  const encrypted = publicKey.encrypt(binaryString(toBytes(masterKey)), 'RSA-OAEP', {
    md: forge.md.sha256.create(),
    mgf1: {md: forge.md.sha256.create()}
  })
  return encodeBase64Url(binaryToBytes(encrypted))
}

async function unwrapKey(wrappedKey, privateKeyPem) {
  const privateKey = forge.pki.privateKeyFromPem(privateKeyPem)
  const decrypted = privateKey.decrypt(binaryString(toBytes(wrappedKey)), 'RSA-OAEP', {
    md: forge.md.sha256.create(),
    mgf1: {md: forge.md.sha256.create()}
  })
  return encodeBase64Url(binaryToBytes(decrypted))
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

function binaryToBytes(value) {
  const bytes = new Uint8Array(value.length)
  for (let index = 0; index < value.length; index++) {
    bytes[index] = value.charCodeAt(index)
  }
  return bytes
}

function binaryString(bytes) {
  let result = ''
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    result += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000))
  }
  return result
}
