import test from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync} from 'node:fs'
import {decodeBase64Url, encodeBase64Url, requestAad} from '../../src/utils/crypto/core/envelope.js'
import {webCryptoAdapter} from '../../src/utils/crypto/providers/webCrypto.js'
import {forgeAdapter} from '../../src/utils/crypto/providers/forge.js'
import forge from 'node-forge'

const vectors = JSON.parse(readFileSync(new URL('../fixtures/crypto-vectors-v1.json', import.meta.url), 'utf8'))

test('Web Crypto 与 Java POST 固定向量互解', async () => {
  const vector = vectors.request
  const adapter = webCryptoAdapter()
  const key = await adapter.importKey(vectors.c2sKey, ['encrypt', 'decrypt'])

  const plaintext = await adapter.decrypt({
    ciphertext: vector.ciphertext,
    tag: vector.tag,
    key,
    iv: vector.iv,
    aad: requestAad(vector)
  })
  const encrypted = await adapter.encrypt({
    plaintext: vector.plaintext,
    key,
    iv: vector.iv,
    aad: requestAad(vector)
  })

  assert.equal(plaintext, vector.plaintext)
  assert.equal(encrypted.ciphertext, vector.ciphertext)
  assert.equal(encrypted.tag, vector.tag)
})

test('Web Crypto 与 Java GET q 固定向量互解', async () => {
  const vector = vectors.getRequest
  const adapter = webCryptoAdapter()
  const key = await adapter.importKey(vectors.c2sKey, ['decrypt'])

  const plaintext = await adapter.decrypt({
    ciphertext: vector.ciphertext,
    tag: vector.tag,
    key,
    iv: vector.iv,
    aad: requestAad(vector)
  })

  assert.equal(plaintext, vector.plaintext)
  assert.deepEqual(JSON.parse(new TextDecoder().decode(decodeBase64Url(plaintext))), {
    query: {pageNum: 1, pageSize: 10},
    body: null
  })
})

test('Web Crypto 拒绝篡改 tag', async () => {
  const vector = vectors.request
  const adapter = webCryptoAdapter()
  const key = await adapter.importKey(vectors.c2sKey, ['decrypt'])
  const tag = decodeBase64Url(vector.tag)
  tag[0] ^= 1

  await assert.rejects(() => adapter.decrypt({
    ciphertext: vector.ciphertext,
    tag: encodeBase64Url(tag),
    key,
    iv: vector.iv,
    aad: requestAad(vector)
  }))
})

test('Web Crypto RSA-OAEP-SHA256 包装与解包主密钥', async () => {
  const adapter = webCryptoAdapter()
  const keyPair = await globalThis.crypto.subtle.generateKey({
    name: 'RSA-OAEP',
    modulusLength: 3072,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash: 'SHA-256'
  }, true, ['wrapKey', 'unwrapKey'])
  const publicPem = toPem('PUBLIC KEY', await globalThis.crypto.subtle.exportKey('spki', keyPair.publicKey))
  const privatePem = toPem('PRIVATE KEY', await globalThis.crypto.subtle.exportKey('pkcs8', keyPair.privateKey))

  const wrapped = await adapter.wrapKey(vectors.masterKey, publicPem)
  const unwrapped = await adapter.unwrapKey(wrapped, privatePem)

  assert.equal(unwrapped, vectors.masterKey)
})

test('forge 与 Java POST/GET 固定向量互解', async () => {
  const adapter = forgeAdapter()
  for (const vector of [vectors.request, vectors.getRequest]) {
    const plaintext = await adapter.decrypt({
      ciphertext: vector.ciphertext,
      tag: vector.tag,
      key: vectors.c2sKey,
      iv: vector.iv,
      aad: requestAad(vector)
    })
    const encrypted = await adapter.encrypt({
      plaintext: vector.plaintext,
      key: vectors.c2sKey,
      iv: vector.iv,
      aad: requestAad(vector)
    })

    assert.equal(plaintext, vector.plaintext)
    assert.equal(encrypted.ciphertext, vector.ciphertext)
    assert.equal(encrypted.tag, vector.tag)
  }
})

test('forge 拒绝篡改 tag', async () => {
  const vector = vectors.request
  const adapter = forgeAdapter()
  const tag = decodeBase64Url(vector.tag)
  tag[0] ^= 1

  await assert.rejects(() => adapter.decrypt({
    ciphertext: vector.ciphertext,
    tag: encodeBase64Url(tag),
    key: vectors.c2sKey,
    iv: vector.iv,
    aad: requestAad(vector)
  }), /tag|authentication/i)
})

test('Web Crypto 与 forge RSA-OAEP-SHA256 双向互解', async () => {
  const forgeProvider = forgeAdapter()
  const webProvider = webCryptoAdapter()
  const keyPair = forge.pki.rsa.generateKeyPair({bits: 3072})
  const publicPem = forge.pki.publicKeyToPem(keyPair.publicKey)
  const privateDer = forge.asn1.toDer(
    forge.pki.wrapRsaPrivateKey(forge.pki.privateKeyToAsn1(keyPair.privateKey))).getBytes()
  const privatePem = forge.pem.encode({type: 'PRIVATE KEY', body: privateDer, maxline: 64})

  const wrappedByWeb = await webProvider.wrapKey(vectors.masterKey, publicPem)
  const wrappedByForge = await forgeProvider.wrapKey(vectors.masterKey, publicPem)

  assert.equal(await forgeProvider.unwrapKey(wrappedByWeb, privatePem), vectors.masterKey)
  assert.equal(await webProvider.unwrapKey(wrappedByForge, privatePem), vectors.masterKey)
})

function toPem(label, bytes) {
  const encoded = Buffer.from(bytes).toString('base64').match(/.{1,64}/g).join('\n')
  return `-----BEGIN ${label}-----\n${encoded}\n-----END ${label}-----`
}
