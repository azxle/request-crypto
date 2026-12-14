import {encryptRequestPayload, decryptResponseEnvelope} from './adapter.js'
import {establishSession} from './handshake.js'

const DEFAULT_REFRESH_BEFORE_SECONDS = 30

function normalizeMethod(method) {
  return (method || 'get').toUpperCase()
}

function defaultResolvePath(config) {
  const raw = config.url ?? ''
  const withoutOrigin = raw.replace(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^/]+/, '')
  const [path] = withoutOrigin.split('?')
  return path || '/'
}

function isExcluded(path, excludePatterns) {
  return excludePatterns.some((pattern) => {
    if (typeof pattern === 'string') {
      return pattern.endsWith('**') ? path.startsWith(pattern.slice(0, -2)) : path === pattern
    }
    if (pattern instanceof RegExp) {
      return pattern.test(path)
    }
    return false
  })
}

/**
 * 给 axios 实例挂加解密拦截器。会话由本模块惰性握手并缓存，到期前自动重建。
 * 握手端点（默认 /crypto/bootstrap、/crypto/session）自身保持明文，不纳入加解密。
 *
 * @param {object} instance axios 实例（含 interceptors.request/response）
 * @param {object} options
 * @param {object} options.adapter 已创建的 crypto adapter
 * @param {function} [options.fetchImpl] 握手用的 fetch
 * @param {string} [options.baseUrl] 后端根地址
 * @param {function} [options.resolvePath] 从 axios config 还原成服务端 getRequestURI 的 path
 * @param {Array<string|RegExp>} [options.exclude] 明文放行的路径规则（默认含两个握手端点）
 * @param {number} [options.refreshBeforeSeconds] 到期前多少秒重建会话
 * @param {function} [options.getSession]/[options.setSession] 外部会话存储钩子（SSR/多实例共享）
 */
export function attachCryptoInterceptors(instance, options) {
  if (!instance?.interceptors?.request || !instance?.interceptors?.response) {
    throw new Error('attachCryptoInterceptors 需要一个 axios 实例')
  }
  const adapter = options.adapter
  if (!adapter) {
    throw new Error('attachCryptoInterceptors 需要 crypto adapter')
  }
  const resolvePath = options.resolvePath ?? defaultResolvePath
  const exclude = options.exclude ?? ['/crypto/bootstrap', '/crypto/session']
  const refreshBefore = options.refreshBeforeSeconds ?? DEFAULT_REFRESH_BEFORE_SECONDS
  const nowSeconds = () => Math.floor(Date.now() / 1000)

  let cachedSession = typeof options.getSession === 'function' ? options.getSession() ?? null : null
  let pendingHandshake = null

  function storeSession(session) {
    cachedSession = session
    if (typeof options.setSession === 'function') {
      options.setSession(session)
    }
  }

  function sessionUsable(session) {
    return session && typeof session.expiresAt === 'number' && session.expiresAt - refreshBefore > nowSeconds()
  }

  async function ensureSession() {
    if (sessionUsable(cachedSession)) {
      return cachedSession
    }
    if (!pendingHandshake) {
      pendingHandshake = establishSession({
        fetchImpl: options.fetchImpl,
        baseUrl: options.baseUrl,
        adapter,
        verifyFingerprint: options.verifyFingerprint
      }).then((session) => {
        storeSession(session)
        return session
      }).finally(() => {
        pendingHandshake = null
      })
    }
    return pendingHandshake
  }

  instance.interceptors.request.use(async (config) => {
    const path = resolvePath(config)
    if (isExcluded(path, exclude)) {
      return config
    }
    const session = await ensureSession()
    const method = normalizeMethod(config.method)
    const envelope = await encryptRequestPayload(
      adapter, session, method, path, config.params, config.data)
    config.__crypto = {path, method}
    config.params = undefined
    config.data = envelope
    if (config.headers && typeof config.headers.set === 'function') {
      config.headers.set('content-type', 'application/json')
    } else if (config.headers) {
      config.headers['content-type'] = 'application/json'
    }
    return config
  })

  instance.interceptors.response.use(async (response) => {
    const path = response.config?.__crypto?.path
    const method = response.config?.__crypto?.method
    if (!path || !method) {
      return response
    }
    const session = cachedSession
    if (!session) {
      return response
    }
    response.data = await decryptResponseEnvelope(adapter, session, method, path, response.data)
    return response
  }, (error) => Promise.reject(error))

  return {
    resetSession() {
      storeSession(null)
    },
    getSession() {
      return cachedSession
    }
  }
}
