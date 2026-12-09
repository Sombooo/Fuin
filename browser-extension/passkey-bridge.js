(function () {
  'use strict';

  if (window.__fuinPasskeyBridgeInstalled) return;
  window.__fuinPasskeyBridgeInstalled = true;

  if (!window.PublicKeyCredential || !navigator.credentials) return;

  const origCreate = typeof navigator.credentials.create === 'function'
    ? navigator.credentials.create.bind(navigator.credentials)
    : null;
  const origGet = typeof navigator.credentials.get === 'function'
    ? navigator.credentials.get.bind(navigator.credentials)
    : null;

  if (!origCreate || !origGet) return;

  const CHANNEL_TOKEN = (() => {
    const arr = new Uint8Array(16);
    crypto.getRandomValues(arr);
    return Array.from(arr, (b) => b.toString(16).padStart(2, '0')).join('');
  })();

  const pending = new Map();

  function toUint8Array(buf) {
    if (!buf) return null;
    if (buf instanceof ArrayBuffer) return new Uint8Array(buf);
    if (ArrayBuffer.isView(buf)) return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    return null;
  }

  function bufToB64u(buf) {
    const u8 = toUint8Array(buf);
    if (!u8) return '';
    let bin = '';
    for (let i = 0; i < u8.length; i++) {
      bin += String.fromCharCode(u8[i]);
    }
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function b64uToArrayBuffer(b64u) {
    if (!b64u) return null;
    const pad = b64u.length % 4 === 0 ? '' : '='.repeat(4 - (b64u.length % 4));
    const b64 = String(b64u).replace(/-/g, '+').replace(/_/g, '/') + pad;
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    return bytes.buffer;
  }

  window.addEventListener('message', (event) => {
    if (event.source !== window || event.origin !== window.location.origin) return;
    const d = event.data;
    if (!d || d.__fuinPasskey !== 'res' || !d.reqId) return;
    const entry = pending.get(d.reqId);
    if (!entry) return;
    pending.delete(d.reqId);
    clearTimeout(entry.timer);
    entry.resolve(d.result || { fallback: true });
  });

  function sendToExtension(action, payload) {
    return new Promise((resolve) => {
      const reqId = CHANNEL_TOKEN + '-' + Math.random().toString(36).slice(2, 10) + '-' + Date.now();
      const timer = setTimeout(() => {
        pending.delete(reqId);
        resolve({ fallback: true, error: 'timeout' });
      }, 25000);
      pending.set(reqId, { resolve, timer });
      window.postMessage(
        { __fuinPasskey: 'req', action, reqId, payload },
        window.location.origin
      );
    });
  }

  function buildCredentialObject(mode, rawCred) {
    const rawIdBuf = b64uToArrayBuffer(rawCred.rawIdB64u || rawCred.id);
    const clientDataBuf = b64uToArrayBuffer(rawCred.response.clientDataJSONB64u);

    let responseObj;
    if (mode === 'create') {
      const attObjBuf = b64uToArrayBuffer(rawCred.response.attestationObjectB64u);
      const authDataBuf = b64uToArrayBuffer(rawCred.response.authenticatorDataB64u);
      const pubKeyBuf = b64uToArrayBuffer(rawCred.response.publicKeyB64u);
      const pubAlg = Number(rawCred.response.publicKeyAlgorithm || -7);
      const transports = Array.isArray(rawCred.response.transports)
        ? [...rawCred.response.transports]
        : ['internal', 'hybrid'];

      responseObj = {
        clientDataJSON: clientDataBuf,
        attestationObject: attObjBuf,
        getTransports: () => [...transports],
        getAuthenticatorData: () => authDataBuf,
        getPublicKey: () => pubKeyBuf,
        getPublicKeyAlgorithm: () => pubAlg,
      };
    } else {
      const authDataBuf = b64uToArrayBuffer(rawCred.response.authenticatorDataB64u);
      const sigBuf = b64uToArrayBuffer(rawCred.response.signatureB64u);
      const userHandleBuf = rawCred.response.userHandleB64u
        ? b64uToArrayBuffer(rawCred.response.userHandleB64u)
        : null;

      responseObj = {
        clientDataJSON: clientDataBuf,
        authenticatorData: authDataBuf,
        signature: sigBuf,
        userHandle: userHandleBuf,
      };
    }

    const cred = {
      id: rawCred.id,
      rawId: rawIdBuf,
      type: 'public-key',
      authenticatorAttachment: rawCred.authenticatorAttachment || 'platform',
      response: responseObj,
      getClientExtensionResults: () => ({}),
      toJSON: () => {
        if (mode === 'create') {
          return {
            id: rawCred.id,
            rawId: rawCred.rawIdB64u || rawCred.id,
            type: 'public-key',
            authenticatorAttachment: 'platform',
            clientExtensionResults: {},
            response: {
              clientDataJSON: rawCred.response.clientDataJSONB64u,
              attestationObject: rawCred.response.attestationObjectB64u,
              authenticatorData: rawCred.response.authenticatorDataB64u,
              publicKey: rawCred.response.publicKeyB64u,
              publicKeyAlgorithm: Number(rawCred.response.publicKeyAlgorithm || -7),
              transports: rawCred.response.transports || ['internal', 'hybrid'],
            },
          };
        }
        return {
          id: rawCred.id,
          rawId: rawCred.rawIdB64u || rawCred.id,
          type: 'public-key',
          authenticatorAttachment: 'platform',
          clientExtensionResults: {},
          response: {
            clientDataJSON: rawCred.response.clientDataJSONB64u,
            authenticatorData: rawCred.response.authenticatorDataB64u,
            signature: rawCred.response.signatureB64u,
            ...(rawCred.response.userHandleB64u ? { userHandle: rawCred.response.userHandleB64u } : {}),
          },
        };
      },
    };

    try {
      Object.setPrototypeOf(cred, window.PublicKeyCredential.prototype);
    } catch {}
    return cred;
  }

  navigator.credentials.create = async function fuinPasskeyCreate(options) {
    if (
      !options ||
      !options.publicKey ||
      options.mediation === 'conditional' ||
      options.mediation === 'silent' ||
      window.location.protocol !== 'https:'
    ) {
      return origCreate(options);
    }

    try {
      const pk = options.publicKey;
      const payload = {
        rpId: pk.rp && pk.rp.id ? String(pk.rp.id) : window.location.hostname,
        rpName: pk.rp && pk.rp.name ? String(pk.rp.name) : window.location.hostname,
        userIdB64u: pk.user && pk.user.id ? bufToB64u(pk.user.id) : '',
        userName: pk.user && pk.user.name ? String(pk.user.name) : '',
        userDisplayName: pk.user && pk.user.displayName ? String(pk.user.displayName) : '',
        challengeB64u: bufToB64u(pk.challenge),
        pubKeyCredParams: Array.isArray(pk.pubKeyCredParams)
          ? pk.pubKeyCredParams.map((p) => Number(p && p.alg)).filter((n) => Number.isInteger(n))
          : [],
        excludeCredentials: Array.isArray(pk.excludeCredentials)
          ? pk.excludeCredentials.map((c) => bufToB64u(c && c.id)).filter(Boolean)
          : [],
      };

      const res = await sendToExtension('create', payload);
      if (res && res.ok && res.credential && !res.fallback) {
        return buildCredentialObject('create', res.credential);
      }
    } catch {}

    return origCreate(options);
  };

  navigator.credentials.get = async function fuinPasskeyGet(options) {
    if (
      !options ||
      !options.publicKey ||
      options.mediation === 'conditional' ||
      options.mediation === 'silent' ||
      window.location.protocol !== 'https:'
    ) {
      return origGet(options);
    }

    try {
      const pk = options.publicKey;
      const payload = {
        rpId: pk.rpId ? String(pk.rpId) : window.location.hostname,
        challengeB64u: bufToB64u(pk.challenge),
        allowCredentials: Array.isArray(pk.allowCredentials)
          ? pk.allowCredentials.map((c) => bufToB64u(c && c.id)).filter(Boolean)
          : [],
      };

      const res = await sendToExtension('get', payload);
      if (res && res.ok && res.credential && !res.fallback) {
        return buildCredentialObject('get', res.credential);
      }
    } catch {}

    return origGet(options);
  };
})();
