'use strict';

/**
 * FUIN — macOS Touch ID / LocalAuthentication Error Classifier
 *
 * Maps Electron `systemPreferences.promptTouchID()` rejections (LAErrorDomain)
 * into deterministic app-level error codes so biometric lockout (Code -8) and
 * unavailable states trigger clear guidance or safe native dialog fallback,
 * while explicit user cancellations (-2/-4/-9) never bypass cancellation.
 *
 * Security invariant: When a numeric OS error code is present, it is
 * authoritative and message regexes are NOT evaluated (preventing crafted
 * key titles or RP names echoed in error strings from overriding cancel/fail).
 */

function extractOsErrorCode(err) {
  if (!err || typeof err !== 'object') return null;
  if (typeof err.code === 'number' && Number.isInteger(err.code) && err.code < 0) {
    return err.code;
  }
  const msg = typeof err.message === 'string' ? err.message : String(err);
  const match = msg.match(/\bcode\s*[:=]?\s*(-?\d+)\b/i);
  if (match) {
    const parsed = Number(match[1]);
    if (Number.isInteger(parsed) && parsed < 0) {
      return parsed;
    }
  }
  return null;
}

function classifyTouchIdError(err) {
  const osErrorCode = extractOsErrorCode(err);

  // Authoritative numeric OS error code path (no message regex override)
  if (osErrorCode !== null) {
    if (osErrorCode === -8) {
      return { code: 'biometry-lockout', osErrorCode: -8, isLockout: true, shouldFallbackToDialog: true };
    }
    if (osErrorCode === -5 || osErrorCode === -6 || osErrorCode === -7) {
      return { code: 'touchid-unavailable', osErrorCode, isLockout: false, shouldFallbackToDialog: true };
    }
    if (osErrorCode === -2 || osErrorCode === -4 || osErrorCode === -9) {
      return { code: 'biometric-canceled', osErrorCode, isLockout: false, shouldFallbackToDialog: false };
    }
    if (osErrorCode === -1) {
      return { code: 'biometric-failed', osErrorCode: -1, isLockout: false, shouldFallbackToDialog: false };
    }
    return { code: 'biometric-error', osErrorCode, isLockout: false, shouldFallbackToDialog: false };
  }

  // Fallback text classification (cancel/fail checked BEFORE lockout/unavailable)
  const msg = err
    ? (typeof err === 'string' ? err : (typeof err.message === 'string' ? err.message : String(err)))
    : '';

  if (/cancel(?:ed|led)/i.test(msg)) {
    return { code: 'biometric-canceled', osErrorCode: null, isLockout: false, shouldFallbackToDialog: false };
  }
  if (/authentication\s*failed/i.test(msg)) {
    return { code: 'biometric-failed', osErrorCode: -1, isLockout: false, shouldFallbackToDialog: false };
  }
  if (/biometry\s*(?:is\s*)?locked\s*out|touch\s*id\s*lockout|laerrorbiometrylockout|laerrortouchidlockout/i.test(msg)) {
    return { code: 'biometry-lockout', osErrorCode: -8, isLockout: true, shouldFallbackToDialog: true };
  }
  if (/not\s*available|not\s*enrolled|passcode\s*not\s*set/i.test(msg)) {
    return { code: 'touchid-unavailable', osErrorCode: null, isLockout: false, shouldFallbackToDialog: true };
  }

  return { code: 'biometric-error', osErrorCode: null, isLockout: false, shouldFallbackToDialog: false };
}

function isBiometryLockoutError(err) {
  return classifyTouchIdError(err).isLockout;
}

module.exports = {
  extractOsErrorCode,
  classifyTouchIdError,
  isBiometryLockoutError,
};
