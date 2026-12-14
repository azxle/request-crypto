import test from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import {createCipheriv, createDecipheriv, createPrivateKey, createHmac} from 'node:crypto'
import {createCryptoAdapter} from '../../src/utils/crypto/core/adapter.js'
import {attachCryptoInterceptors} from '../../src/utils/crypto/core/interceptor.js'
import {buildRequestPayload, serializeRequestPayload} from '../../src/utils/crypto/core/envelope.js'

const KEY_ID = '2026-01'
const b64url = (buf) => Buffer.from(buf).toString('base64url')

// —— 独立服务端模拟（node:crypto），镜像 Java CryptoController / Filter / Advice ——
function makeServer() {
  const {publicKey, privateKey} = crypto.generateKeyPairSync('rsa', {modulusLength: 3072})
  const spki = publicKey.export({type: 'spki', format: 'der'})
  const fingerprint = 'SHA-256:' + b64url(crypto.createHash('sha256').update(spki).digest())
  const publicKeyPem = publicKey.export({type: 'spki', format: 'pem'})
  const priv = createPrivateKey(privateKey.export({type: 'pkcs8', format: 'pem'}))
  const sessions = new Map()

  return {
    bootstrap() {
      return {code: 0, msg: 'ok', data: {version: 1, keyId: KEY_ID, publicKeyPem, fingerprint,
        expiresAt: Math.floor(Date.now() / 1000) + 900}}
    },
    session(body) {
      assert.equal(body.keyId, KEY_ID)
      const masterKey = crypto.privateDecrypt({key: priv, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: 'sha256'}, Buffer.from(body.wrappedKey, 'base64url'))
      assert.equal(masterKey.length, 32)
      const serverRandom = crypto.randomBytes(32)
      const sessionId = b64url(crypto.randomBytes(32))
      const expiresAt = Math.floor(Date.now() / 1000) + 900
      const serverRandomUrl = b64url(serverRandom)
      const proof = createHmac('sha256', masterKey)
        .update(`EC1:SESSION|${sessionId}|${serverRandomUrl}|${expiresAt}`).digest()
      const c2s = hkdf(masterKey, Buffer.concat([Buffer.from(body.clientRandom, 'base64url'), serverRandom]), 'EC1:C2S')
      const s2c = hkdf(masterKey, Buffer.concat([Buffer.from(body.clientRandom, 'base64url'), serverRandom]), 'EC1:S2C')
      sessions.set(sessionId, {c2s, s2c, expiresAt})
      return {code: 0, msg: 'ok', data: {sessionId, serverRandom: serverRandomUrl, expiresAt, serverProof: b64url(proof)}}
    },
    // Filter 侧：用 requestAad+c2s 解客户端请求信封
    decryptRequest(sessionId, envelope, method, path) {
      const {c2s} = sessions.get(sessionId)
      const aad = `EC1|REQUEST|${method}|${path}|${sessionId}|${envelope.ts}|${envelope.nonce}`
      return gcmDecrypt(c2s, envelope.iv, envelope.ciphertext, envelope.tag, aad).toString('utf8')
    },
    // Advice 侧：用 responseAad+s2c 加密业务返回值
    encryptResponse(sessionId, method, path, obj) {
      const {s2c} = sessions.get(sessionId)
      const ts = Math.floor(Date.now() / 1000)
      const nonce = b64url(crypto.randomBytes(12))
      const iv = b64url(crypto.randomBytes(12))
      const plaintext = Buffer.from(JSON.stringify(obj), 'utf8')
      const {ciphertext, tag} = gcmEncrypt(s2c, iv, plaintext, `EC1|RESPONSE|${method}|${path}|${sessionId}|${ts}|${nonce}`)
      return {v: 1, alg: 'AES-256-GCM+RSA-OAEP-256+HKDF-SHA256', sessionId, ts, nonce, iv, ciphertext, tag}
    }
  }
}

function hkdf(ikm, salt, info) {
  const prk = createHmac('sha256', salt).update(ikm).digest()
  return createHmac('sha256', prk).update(Buffer.concat([Buffer.from(info, 'utf8'), Buffer.from([1])])).digest()
}
function gcmEncrypt(key, ivB64, plaintext, aad) {
  const c = createCipheriv('aes-256-gcm', key, Buffer.from(ivB64, 'base64url'), {authTagLength: 16})
  c.setAAD(Buffer.from(aad, 'utf8'))
  const out = Buffer.concat([c.update(plaintext), c.final()])
  return {ciphertext: b64url(out), tag: b64url(c.getAuthTag())}
}
function gcmDecrypt(key, ivB64, ctB64, tagB64, aad) {
  const d = createDecipheriv('aes-256-gcm', key, Buffer.from(ivB64, 'base64url'), {authTagLength: 16})
  d.setAAD(Buffer.from(aad, 'utf8'))
  d.setAuthTag(Buffer.from(tagB64, 'base64url'))
  return Buffer.concat([d.update(Buffer.from(ctB64, 'base64url')), d.final()])
}

function fakeAxios() {
  const reqHandlers = []
  const resHandlers = []
  return {
    interceptors: {
      request: {use: (fn) => reqHandlers.push(fn)},
      response: {use: (fn, rej) => resHandlers.push({fn, rej})}
    },
    runRequest: (config) => reqHandlers[0](config),
    runResponse: (response) => resHandlers[0].fn(response),
    _resHandlers: resHandlers
  }
}

function makeFetch(server, counter) {
  return async (url, init = {}) => {
    counter.calls.push({url, method: init.method || 'GET'})
    const json = (obj) => ({ok: true, status: 200, json: async () => obj})
    if (url.endsWith('/crypto/bootstrap')) return json(server.bootstrap())
    if (url.endsWith('/crypto/session')) return json(server.session(JSON.parse(init.body)))
    throw new Error('unexpected url ' + url)
  }
}

test('握手建立会话并校验指纹与 serverProof', async () => {
  const server = makeServer()
  const adapter = await createCryptoAdapter({provider: 'webcrypto'})
  const counter = {calls: []}
  const instance = fakeAxios()
  const handle = attachCryptoInterceptors(instance, {
    adapter, baseUrl: 'http://api.test', fetchImpl: makeFetch(server, counter)
  })

  const config = {method: 'post', url: '/api/orders', params: {page: 1}, data: {name: 'alice'}, headers: {}}
  const out = await instance.runRequest(config)

  assert.deepEqual(counter.calls.map((c) => c.url), [
    'http://api.test/crypto/bootstrap', 'http://api.test/crypto/session'], '握手顺序应为 bootstrap→session')
  assert.equal(out.url, '/api/orders', 'path 不应被破坏')
  assert.equal(out.params, undefined, '请求参数应并入密文、清空 params')
  assert.ok(out.__crypto.path === '/api/orders' && out.__crypto.method === 'POST', '应记录对齐用的 path/method')
  assert.equal(typeof out.data.ciphertext, 'string')

  // 独立服务端解回，验证客户端加密正确
  const session = handle.getSession()
  const plaintext = server.decryptRequest(session.sessionId, out.data, 'POST', '/api/orders')
  assert.equal(plaintext, serializeRequestPayload(buildRequestPayload({page: 1}, {name: 'alice'})))
})

test('响应信封用 responseAad+s2c 解密并还原业务对象', async () => {
  const server = makeServer()
  const adapter = await createCryptoAdapter({provider: 'webcrypto'})
  const counter = {calls: []}
  const instance = fakeAxios()
  const handle = attachCryptoInterceptors(instance, {adapter, baseUrl: '', fetchImpl: makeFetch(server, counter)})

  const config = {method: 'get', url: '/api/orders/list', params: {size: 10}, data: undefined, headers: {}}
  const out = await instance.runRequest(config)
  const session = handle.getSession()
  const business = {code: 0, msg: 'ok', data: [{id: 1}, {id: 2}]}
  const envelope = server.encryptResponse(session.sessionId, out.__crypto.method, out.__crypto.path, business)
  const response = await instance.runResponse({config: out, data: envelope})
  assert.deepEqual(response.data, business, '响应应被还原为业务对象')
})

test('握手端点自身与排除路径保持明文', async () => {
  const server = makeServer()
  const adapter = await createCryptoAdapter({provider: 'webcrypto'})
  const counter = {calls: []}
  const instance = fakeAxios()
  attachCryptoInterceptors(instance, {adapter, baseUrl: '', fetchImpl: makeFetch(server, counter)})

  const config = {method: 'post', url: '/crypto/session', data: {x: 1}, headers: {}}
  const out = await instance.runRequest(config)
  assert.deepEqual(out.data, {x: 1}, '排除路径不应加密')
  assert.equal(out.__crypto, undefined)
  assert.equal(counter.calls.length, 0, '排除路径不应触发握手')
})

test('会话在 TTL 内复用、过期后重建', async () => {
  const server = makeServer()
  const adapter = await createCryptoAdapter({provider: 'webcrypto'})
  const counter = {calls: []}
  const instance = fakeAxios()
  attachCryptoInterceptors(instance, {adapter, baseUrl: '', fetchImpl: makeFetch(server, counter), refreshBeforeSeconds: 30})

  const mk = () => ({method: 'post', url: '/api/a', params: {}, data: {v: 1}, headers: {}})
  await instance.runRequest(mk())
  await instance.runRequest(mk())
  assert.equal(counter.calls.filter((c) => c.url.endsWith('/crypto/session')).length, 1, 'TTL 内只握手一次')

  const realNow = Date.now
  try {
    Date.now = () => realNow() + 1000 * 1000  // 越过 900s TTL
    await instance.runRequest(mk())
  } finally {
    Date.now = realNow
  }
  assert.equal(counter.calls.filter((c) => c.url.endsWith('/crypto/session')).length, 2, '过期后应重建会话')
})
