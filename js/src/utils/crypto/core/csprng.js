export class CryptoUnsupportedError extends Error {
  constructor(message = '当前环境不支持安全随机数') {
    super(message)
    this.name = 'CryptoUnsupportedError'
  }
}

export function hasSecureRandom() {
  return typeof globalThis.crypto?.getRandomValues === 'function'
}

export function defaultCsprng(length) {
  if (!Number.isInteger(length) || length <= 0) {
    throw new TypeError('随机数长度必须为正整数')
  }
  if (!hasSecureRandom()) {
    throw new CryptoUnsupportedError()
  }
  const bytes = new Uint8Array(length)
  globalThis.crypto.getRandomValues(bytes)
  return bytes
}
