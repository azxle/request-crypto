import {decodeBase64Url, encodeBase64Url} from './envelope.js'

const encoder = new TextEncoder()

export async function derive(masterKey, clientRandom, serverRandom) {
  const subtle = requireSubtle()
  const ikm = decodeBase64Url(masterKey)
  const left = decodeBase64Url(clientRandom)
  const right = decodeBase64Url(serverRandom)
  const salt = new Uint8Array(left.length + right.length)
  salt.set(left)
  salt.set(right, left.length)

  const extractKey = await subtle.importKey('raw', salt, {name: 'HMAC', hash: 'SHA-256'}, false, ['sign'])
  const prk = new Uint8Array(await subtle.sign('HMAC', extractKey, ikm))
  const expandKey = await subtle.importKey('raw', prk, {name: 'HMAC', hash: 'SHA-256'}, false, ['sign'])

  try {
    const c2sKey = await expand(expandKey, encoder.encode('EC1:C2S'))
    const s2cKey = await expand(expandKey, encoder.encode('EC1:S2C'))
    return {
      c2sKey: encodeBase64Url(c2sKey),
      s2cKey: encodeBase64Url(s2cKey)
    }
  } finally {
    ikm.fill(0)
    left.fill(0)
    right.fill(0)
    salt.fill(0)
    prk.fill(0)
  }
}

async function expand(key, info) {
  const subtle = requireSubtle()
  const input = new Uint8Array(info.length + 1)
  input.set(info)
  input[input.length - 1] = 1
  const output = new Uint8Array(await subtle.sign('HMAC', key, input))
  input.fill(0)
  return output
}

function requireSubtle() {
  if (!globalThis.crypto?.subtle) {
    throw new Error('当前环境不支持 Web Crypto')
  }
  return globalThis.crypto.subtle
}
