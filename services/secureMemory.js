'use strict';

/**
 * ═══════════════════════════════════════════════════════════════════════════════
 * FUIN SECURE MEMORY: services/secureMemory.js
 *
 * Native guarded-memory utilities backed by libsodium (`sodium-native`):
 * - `sodium_malloc` allocates out-of-V8-heap pages with guard pages & canaries
 * - `sodium_mprotect_noaccess` / `sodium_mprotect_readonly` enforces PROT_NONE
 *   when secrets are idle and PROT_READ only for the duration of a callback
 * - `sodium_memzero` guarantees non-elided memory zeroization
 * ═══════════════════════════════════════════════════════════════════════════════
 */

let sodium = null;
try {
  sodium = require('sodium-native');
} catch {
  sodium = null;
}

const hasNativeGuard = Boolean(
  sodium &&
  typeof sodium.sodium_malloc === 'function' &&
  typeof sodium.sodium_memzero === 'function' &&
  typeof sodium.sodium_mprotect_noaccess === 'function' &&
  typeof sodium.sodium_mprotect_readonly === 'function' &&
  typeof sodium.sodium_mprotect_readwrite === 'function'
);

function zeroBuffer(buf) {
  if (!buf || !Buffer.isBuffer(buf) || buf.length === 0) return;
  if (sodium && typeof sodium.sodium_memzero === 'function') {
    try {
      sodium.sodium_memzero(buf);
      return;
    } catch {}
  }
  buf.fill(0);
}

function lockBuffer(buf) {
  if (sodium && typeof sodium.sodium_mlock === 'function' && Buffer.isBuffer(buf) && buf.length > 0) {
    try {
      sodium.sodium_mlock(buf);
      return true;
    } catch {}
  }
  return false;
}

function unlockBuffer(buf) {
  if (sodium && typeof sodium.sodium_munlock === 'function' && Buffer.isBuffer(buf) && buf.length > 0) {
    try {
      sodium.sodium_munlock(buf);
      return true;
    } catch {}
  }
  return false;
}

function allocGuarded(size) {
  const n = Number(size);
  if (!Number.isInteger(n) || n < 0 || n > 64 * 1024 * 1024) {
    throw new Error('Invalid guarded buffer size');
  }
  if (sodium && typeof sodium.sodium_malloc === 'function') {
    try {
      return sodium.sodium_malloc(n);
    } catch {}
  }
  const buf = Buffer.alloc(n);
  lockBuffer(buf);
  return buf;
}

class GuardedSecret {
  /**
   * @param {Buffer|Uint8Array|string} input
   * @param {{ zeroSource?: boolean }} [options]
   */
  constructor(input, options = {}) {
    let srcBuf;
    let shouldZeroTemp = false;

    if (Buffer.isBuffer(input)) {
      srcBuf = input;
    } else if (ArrayBuffer.isView(input)) {
      srcBuf = Buffer.from(input.buffer, input.byteOffset, input.byteLength);
      shouldZeroTemp = true;
    } else if (typeof input === 'string') {
      srcBuf = Buffer.from(input, 'utf8');
      shouldZeroTemp = true;
    } else {
      throw new Error('GuardedSecret requires a Buffer, TypedArray, or string');
    }

    this._byteLength = srcBuf.length;
    this._destroyed = false;
    this._buf = allocGuarded(this._byteLength);

    try {
      if (this._byteLength > 0) {
        srcBuf.copy(this._buf, 0, 0, this._byteLength);
      }
      if (hasNativeGuard && this._buf.length > 0) {
        try {
          sodium.sodium_mprotect_noaccess(this._buf);
        } catch {}
      }
    } finally {
      if (shouldZeroTemp || (options && options.zeroSource && Buffer.isBuffer(input))) {
        zeroBuffer(srcBuf);
      }
    }
  }

  get isDestroyed() {
    return this._destroyed;
  }

  get byteLength() {
    return this._byteLength;
  }

  /**
   * Temporarily sets memory protection to READ-ONLY, invokes `fn(buf)`,
   * and immediately restores PROT_NONE in `finally` (supports sync & async).
   * @template T
   * @param {(buf: Buffer) => T | Promise<T>} fn
   * @returns {T | Promise<T>}
   */
  withReadOnly(fn) {
    if (this._destroyed || !this._buf) {
      throw new Error('GuardedSecret has been destroyed');
    }
    if (typeof fn !== 'function') {
      throw new Error('withReadOnly requires a callback function');
    }

    const buf = this._buf;
    if (hasNativeGuard && buf.length > 0) {
      sodium.sodium_mprotect_readonly(buf);
    }

    const restoreNoAccess = () => {
      if (!this._destroyed && this._buf && hasNativeGuard && this._buf.length > 0) {
        try {
          sodium.sodium_mprotect_noaccess(this._buf);
        } catch {}
      }
    };

    let result;
    try {
      result = fn(buf);
    } catch (err) {
      restoreNoAccess();
      throw err;
    }

    if (result && typeof result.then === 'function') {
      return result.finally(restoreNoAccess);
    }
    restoreNoAccess();
    return result;
  }

  destroy() {
    if (this._destroyed) return;
    this._destroyed = true;
    const buf = this._buf;
    this._buf = null;
    if (!buf) return;
    if (hasNativeGuard && buf.length > 0) {
      try {
        sodium.sodium_mprotect_readwrite(buf);
      } catch {}
    }
    zeroBuffer(buf);
    if (!hasNativeGuard) {
      unlockBuffer(buf);
    }
  }
}

class GuardedKeyStore {
  constructor() {
    this._store = new Map();
  }

  set(id, secretInput, options = {}) {
    if (typeof id !== 'string' || !id) {
      throw new Error('GuardedKeyStore key id must be a non-empty string');
    }
    if (this._store.has(id)) {
      try {
        this._store.get(id).destroy();
      } catch {}
    }
    const secret = secretInput instanceof GuardedSecret
      ? secretInput
      : new GuardedSecret(secretInput, options);
    this._store.set(id, secret);
    return true;
  }

  has(id) {
    const item = this._store.get(id);
    return Boolean(item && !item.isDestroyed);
  }

  size() {
    return this._store.size;
  }

  withSecret(id, fn) {
    const item = this._store.get(id);
    if (!item || item.isDestroyed) {
      throw new Error(`Secret not found in GuardedKeyStore: ${id}`);
    }
    return item.withReadOnly(fn);
  }

  delete(id) {
    const item = this._store.get(id);
    if (!item) return false;
    this._store.delete(id);
    item.destroy();
    return true;
  }

  wipeAll() {
    for (const item of this._store.values()) {
      try {
        item.destroy();
      } catch {}
    }
    this._store.clear();
  }
}

module.exports = {
  hasNativeGuard,
  allocGuarded,
  zeroBuffer,
  lockBuffer,
  unlockBuffer,
  GuardedSecret,
  GuardedKeyStore,
};
