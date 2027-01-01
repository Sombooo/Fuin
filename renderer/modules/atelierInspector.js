// ═══════════════════════════════════════════════════════════════════
// FUIN ATELIER 3-PANE INSPECTOR & SIDEBAR COORDINATOR
// renderer/modules/atelierInspector.js
// ═══════════════════════════════════════════════════════════════════

(function (window) {
  'use strict';

  const REVEAL_TIMEOUT_MS = 8000;
  const TOTP_DASH = 75.4;

  let ctx = null;
  let selectedId = null;
  let sortMode = 'recent';
  let activeTag = null;
  let revealedFields = new Set();
  const revealTimers = new Map();
  let historyOpen = false;
  let decryptedHistory = null;
  let totpInterval = null;
  let totpUnlockedForId = null;
  let totpRequestToken = 0;
  let lastFilteredList = [];
  let lastScoreMap = new Map();
  let lastHealthMetrics = null;

  function t(key, vars) {
    return ctx && typeof ctx.t === 'function' ? ctx.t(key, vars) : key;
  }

  function esc(val) {
    if (ctx && typeof ctx.esc === 'function') return ctx.esc(val);
    return String(val == null ? '' : val).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }

  function clearRevealTimers() {
    revealTimers.forEach(function (timerId) {
      clearTimeout(timerId);
    });
    revealTimers.clear();
  }

  function stopLiveTotp() {
    totpRequestToken += 1;
    if (totpInterval) {
      clearInterval(totpInterval);
      totpInterval = null;
    }
  }

  function resetEntryTransientState() {
    clearRevealTimers();
    stopLiveTotp();
    revealedFields.clear();
    historyOpen = false;
    decryptedHistory = null;
    totpUnlockedForId = null;
  }

  function getLang() {
    return (document.documentElement && document.documentElement.lang === 'en') ? 'en' : 'tr';
  }

  function getEntryTypeLabel(type) {
    if (type === 'card') return t('typeCard');
    if (type === 'note') return t('typeNote');
    if (type === 'ssh_key') return t('typeSshKey');
    if (type === 'passkey') return t('typePasskey');
    return t('typeLogin');
  }

  function getEntryEmblemHtml(item) {
    const type = item.type || 'login';
    if (type === 'card') {
      return '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="1" y="4" width="22" height="16" rx="2" ry="2"/><line x1="1" y1="10" x2="23" y2="10"/></svg>';
    }
    if (type === 'note') {
      return '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="16" y1="13" x2="8" y2="13"/><line x1="16" y1="17" x2="8" y2="17"/></svg>';
    }
    if (type === 'ssh_key') {
      return '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>';
    }
    if (type === 'passkey') {
      return '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="10" cy="8" r="4"/><path d="M4 20c0-3.3 2.7-6 6-6"/><path d="M16 14l4 4"/><path d="M20 14l-4 4"/></svg>';
    }
    const locale = getLang() === 'en' ? 'en-US' : 'tr-TR';
    const initials = String(item.site || '?').trim().slice(0, 2).toLocaleUpperCase(locale) || '?';
    return esc(initials);
  }

  function getPasskeyAlgLabel(alg) {
    const map = {
      '-48': 'ML-DSA-44',
      '-49': 'ML-DSA-65',
      '-50': 'ML-DSA-87',
      '-8': 'EdDSA',
      '-7': 'ES256',
    };
    return map[String(Number(alg || -7))] || 'ES256';
  }

  function getCachedLoginScore(entry, scoreMap) {
    if (scoreMap && scoreMap.has(entry.id)) {
      return scoreMap.get(entry.id);
    }
    const cache = ctx && typeof ctx.getScoreCache === 'function' ? ctx.getScoreCache() : null;
    if (cache && entry.password && typeof entry.password === 'object' && cache.has(entry.password)) {
      return cache.get(entry.password);
    }
    return null;
  }

  function updateSidebarState(scoreMap, healthMetrics) {
    if (!ctx) return;
    if (scoreMap instanceof Map) {
      scoreMap.forEach(function (val, key) {
        lastScoreMap.set(key, val);
      });
    }
    if (healthMetrics && typeof healthMetrics.issueCount === 'number') {
      lastHealthMetrics = healthMetrics;
    }

    const allEntries = ctx.getEntries() || [];
    const active = allEntries.filter(function (e) { return !e.isDeleted; });
    const trash = allEntries.filter(function (e) { return e.isDeleted; });

    const counts = {
      all: active.length,
      login: 0,
      card: 0,
      note: 0,
      ssh_key: 0,
      passkey: 0,
      fav: 0,
      trash: trash.length,
    };

    const tagCounts = Object.create(null);
    const fallbackIssueIds = new Set();

    active.forEach(function (e) {
      const type = e.type || 'login';
      if (Object.prototype.hasOwnProperty.call(counts, type)) {
        counts[type] += 1;
      }
      if (e.fav) counts.fav += 1;

      if (Array.isArray(e.tags)) {
        e.tags.forEach(function (rawTag) {
          const tag = String(rawTag || '').trim();
          if (!tag) return;
          tagCounts[tag] = (tagCounts[tag] || 0) + 1;
        });
      }

      if (type === 'login') {
        const score = getCachedLoginScore(e, lastScoreMap);
        if (typeof score === 'number' && score <= 1) {
          fallbackIssueIds.add(e.id);
        }
      }
      if (e.url && typeof e.url === 'string' && /^http:\/\//i.test(e.url.trim())) {
        fallbackIssueIds.add(e.id);
      }
    });

    Object.keys(counts).forEach(function (key) {
      const el = document.querySelector('[data-nav-count="' + key + '"]');
      if (el) el.textContent = String(counts[key]);
    });

    // Tags section
    const tagSec = document.getElementById('tagNavSection');
    const tagWrap = document.getElementById('tagFilters');
    if (tagSec && tagWrap) {
      const sortedTags = Object.keys(tagCounts).sort(function (a, b) {
        if (tagCounts[b] !== tagCounts[a]) return tagCounts[b] - tagCounts[a];
        return a.localeCompare(b, getLang());
      }).slice(0, 16);

      if (activeTag && !Object.prototype.hasOwnProperty.call(tagCounts, activeTag)) {
        activeTag = null;
      }

      if (sortedTags.length === 0) {
        tagSec.style.display = 'none';
        tagWrap.innerHTML = '';
      } else {
        tagSec.style.display = 'flex';
        tagWrap.innerHTML = sortedTags.map(function (tg) {
          const isAct = activeTag === tg;
          return '<button type="button" class="tag-pill' + (isAct ? ' active' : '') + '" data-atelier-tag="' + esc(tg) + '" aria-pressed="' + (isAct ? 'true' : 'false') + '">#' + esc(tg) + '</button>';
        }).join('');
      }
    }

    // Health badge
    const issueCount = lastHealthMetrics && typeof lastHealthMetrics.issueCount === 'number'
      ? lastHealthMetrics.issueCount
      : fallbackIssueIds.size;
    const badgeEl = document.getElementById('sideHealthBadge');
    if (badgeEl) {
      badgeEl.textContent = String(issueCount);
      badgeEl.style.display = issueCount > 0 ? 'inline-block' : 'none';
    }
  }

  function syncHealthMetrics(metrics) {
    if (!ctx || !metrics) return;
    lastHealthMetrics = metrics;
    const issueCount = typeof metrics.issueCount === 'number' ? metrics.issueCount : 0;
    const badgeEl = document.getElementById('sideHealthBadge');
    if (badgeEl) {
      badgeEl.textContent = String(issueCount);
      badgeEl.style.display = issueCount > 0 ? 'inline-block' : 'none';
    }
  }

  function renderSubbar(filteredList) {
    if (!ctx) return;
    const rows = Array.isArray(filteredList) ? filteredList : [];
    const curView = ctx.getCurView();

    const countEl = document.getElementById('listSubCount');
    if (countEl) countEl.textContent = '(' + rows.length + ')';

    const sortEl = document.getElementById('entrySortSelect');
    const emptyTrashBtn = document.getElementById('btnEmptyTrash');
    const isTrash = curView === 'trash';

    if (sortEl) {
      sortEl.style.display = isTrash ? 'none' : 'inline-block';
      sortEl.value = sortMode;
    }
    if (emptyTrashBtn) {
      emptyTrashBtn.style.display = isTrash && rows.length > 0 ? 'inline-block' : 'none';
    }
  }

  function setFieldRevealed(fieldKey, isOpen) {
    if (revealTimers.has(fieldKey)) {
      clearTimeout(revealTimers.get(fieldKey));
      revealTimers.delete(fieldKey);
    }
    if (isOpen) {
      revealedFields.add(fieldKey);
      const timerId = setTimeout(function () {
        revealedFields.delete(fieldKey);
        revealTimers.delete(fieldKey);
        renderDetail(lastFilteredList);
      }, REVEAL_TIMEOUT_MS);
      revealTimers.set(fieldKey, timerId);
    } else {
      revealedFields.delete(fieldKey);
    }
  }

  function formatUpdatedDate(item) {
    const ts = item.updatedAt || item.updated || item.createdAt;
    if (!ts) return '';
    try {
      const d = new Date(ts);
      if (Number.isNaN(d.getTime())) return '';
      return d.toLocaleDateString(getLang() === 'en' ? 'en-US' : 'tr-TR', {
        year: 'numeric',
        month: 'short',
        day: 'numeric',
      });
    } catch {
      return '';
    }
  }

  async function revealIntoContainer(item, fieldKey, containerId, encryptedValue, opts) {
    const options = opts || {};
    const applyFn = async function () {
      const plain = await ctx.memDecrypt(encryptedValue);
      setFieldRevealed(fieldKey, true);
      const el = document.getElementById(containerId);
      if (el) {
        if (options.syntaxColor && ctx.renderSyntaxColoredPassword) {
          ctx.renderSyntaxColoredPassword(el, plain);
        } else {
          el.textContent = plain || '—';
        }
      }
      const btn = document.querySelector('[data-detail-reveal="' + fieldKey + '"]');
      if (btn) btn.textContent = t('detailHide');

      if (options.onAfterReveal) {
        options.onAfterReveal(plain);
      }
    };

    if (revealedFields.has(fieldKey)) {
      setFieldRevealed(fieldKey, false);
      renderDetail(lastFilteredList);
      return;
    }

    if (item.reprompt) {
      ctx.requireReprompt(item.id, applyFn);
    } else {
      await applyFn();
    }
  }

  async function startInlineTotp(item) {
    stopLiveTotp();
    if (!item || !item.totp) return;
    if (item.reprompt && totpUnlockedForId !== item.id) return;

    const myToken = ++totpRequestToken;
    const secret = await ctx.memDecrypt(item.totp);
    if (!secret || myToken !== totpRequestToken) return;

    const tick = async function () {
      if (myToken !== totpRequestToken || selectedId !== item.id) {
        stopLiveTotp();
        return;
      }
      const digitsEl = document.getElementById('detailTotpDigits');
      const secEl = document.getElementById('detailTotpSec');
      const ringEl = document.getElementById('detailTotpRing');
      if (!digitsEl) {
        stopLiveTotp();
        return;
      }

      if (typeof window.TotpEngine !== 'undefined' && typeof window.TotpEngine.calculateTOTP === 'function') {
        const res = await window.TotpEngine.calculateTOTP(secret);
        if (myToken !== totpRequestToken) return;
        digitsEl.textContent = res.formattedToken || '--- ---';
        const rem = Number.isFinite(res.secondsRemaining) ? res.secondsRemaining : (30 - (Math.floor(Date.now() / 1000) % 30));
        const period = res.period || 30;
        if (secEl) secEl.textContent = String(rem);
        if (ringEl) {
          const offset = TOTP_DASH * (1 - rem / period);
          ringEl.setAttribute('stroke-dashoffset', offset.toFixed(1));
        }
      }
    };

    await tick();
    if (myToken === totpRequestToken && selectedId === item.id) {
      totpInterval = setInterval(tick, 1000);
    }
  }

  function renderStrengthRow(score) {
    let cls = 'weak';
    let label = t('detailWeakProt');
    if (typeof score === 'number') {
      if (score >= 3) {
        cls = 'strong';
        label = t('detailStrongProt');
      } else if (score === 2) {
        cls = 'medium';
        label = t('detailMedProt');
      }
    }
    return (
      '<div class="str-row">' +
      '<div class="str-bars ' + cls + '"><span></span><span></span><span></span><span></span></div>' +
      '<span class="str-label ' + cls + '">' + esc(label) + '</span>' +
      '</div>'
    );
  }

  function renderDetail(filteredList) {
    const pane = document.getElementById('entryDetailPane');
    if (!pane || !ctx) return;

    lastFilteredList = Array.isArray(filteredList) ? filteredList : [];
    const curView = ctx.getCurView();

    if (lastFilteredList.length === 0) {
      stopLiveTotp();
      pane.innerHTML =
        '<div class="detail-empty">' +
        '<svg width="32" height="32" viewBox="0 0 38 38" fill="none" aria-hidden="true"><polygon points="19,2 35,10.5 35,27.5 19,36 3,27.5 3,10.5" stroke="var(--b-subtle)" stroke-width="2"/></svg>' +
        '<div class="detail-empty-title">' + esc(curView === 'trash' ? t('navTrash') : t('detailSelectHint')) + '</div>' +
        '<div class="detail-empty-sub">' + esc(t('detailSelectSub')) + '</div>' +
        '</div>';
      return;
    }

    let item = lastFilteredList.find(function (e) { return e.id === selectedId; });
    if (!item) {
      item = lastFilteredList[0];
      if (selectedId !== item.id) {
        selectedId = item.id;
        resetEntryTransientState();
      }
    }

    const type = item.type || 'login';
    const isHttp = item.url && typeof item.url === 'string' && /^http:\/\//i.test(item.url.trim());
    const catName = ctx.catLabel(item.category || (type === 'card' ? 'Finans' : 'Diğer'));
    const updatedStr = formatUpdatedDate(item);
    const hasOpenUrl = item.url && typeof item.url === 'string' && /^https?:\/\//i.test(item.url.trim());

    let primaryCardRows = '';

    if (type === 'login') {
      const score = getCachedLoginScore(item, lastScoreMap);
      primaryCardRows +=
        '<div class="kv-row">' +
        '<div class="kv-left">' +
        '<div class="kv-label">' + esc(t('fieldUser')) + '</div>' +
        '<div class="kv-val">' + esc(item.user || item.username || '—') + '</div>' +
        '</div>' +
        (item.username ? '<div class="kv-actions"><button type="button" class="mini-btn" data-detail-copy="username">' + esc(t('btnCopy')) + '</button></div>' : '') +
        '</div>';

      primaryCardRows +=
        '<div class="kv-row">' +
        '<div class="kv-left">' +
        '<div class="kv-label">' + esc(t('fieldPassword')) + '</div>' +
        '<div class="kv-val mono" id="detailSecretVal">••••••••••••••••</div>' +
        renderStrengthRow(score) +
        '</div>' +
        '<div class="kv-actions">' +
        '<button type="button" class="mini-btn" data-detail-reveal="secret" aria-pressed="false">' + esc(t('detailReveal')) + '</button>' +
        '<button type="button" class="mini-btn" data-detail-copy="password">' + esc(t('btnCopy')) + '</button>' +
        '</div>' +
        '</div>';

      if (item.totp) {
        const totpLocked = Boolean(item.reprompt) && totpUnlockedForId !== item.id;
        if (totpLocked) {
          primaryCardRows +=
            '<div class="kv-row">' +
            '<div class="kv-left">' +
            '<div class="kv-label">' + esc(t('detailTotpLabel')) + '</div>' +
            '<div class="kv-val" style="color:var(--mu);">' + esc(t('detailTotpLocked')) + '</div>' +
            '</div>' +
            '<div class="kv-actions">' +
            '<button type="button" class="mini-btn" id="btnDetailUnlockTotp">' + esc(t('detailTotpUnlock')) + '</button>' +
            '</div>' +
            '</div>';
        } else {
          primaryCardRows +=
            '<div class="kv-row">' +
            '<div class="kv-left">' +
            '<div class="kv-label">' + esc(t('detailTotpLabel')) + '</div>' +
            '<div class="totp-wrap">' +
            '<span class="totp-digits" id="detailTotpDigits">--- ---</span>' +
            '<div class="ring-box" aria-hidden="true">' +
            '<svg width="32" height="32" viewBox="0 0 32 32">' +
            '<circle cx="16" cy="16" r="12" fill="none" stroke="var(--b)" stroke-width="2.5"/>' +
            '<circle id="detailTotpRing" cx="16" cy="16" r="12" fill="none" stroke="var(--ac)" stroke-width="2.5" stroke-dasharray="' + TOTP_DASH + '" stroke-dashoffset="0" transform="rotate(-90 16 16)"/>' +
            '</svg>' +
            '<span class="ring-sec" id="detailTotpSec">30</span>' +
            '</div>' +
            '</div>' +
            '</div>' +
            '<div class="kv-actions">' +
            '<button type="button" class="mini-btn" id="btnDetailCopyTotp">' + esc(t('btnCopy')) + '</button>' +
            '</div>' +
            '</div>';
        }
      }
    } else if (type === 'card') {
      const rawNum = (item.cardNumber && typeof item.cardNumber === 'string') ? item.cardNumber.replace(/\D/g, '') : '';
      const l4 = item.cardLastFour || rawNum.slice(-4) || '••••';
      const brandInfo = ctx.detectCardBrand ? ctx.detectCardBrand(rawNum) : null;
      const brandName = (brandInfo && brandInfo.name) ? brandInfo.name : (item.cardBrand ? String(item.cardBrand).toUpperCase() : '');

      primaryCardRows +=
        '<div class="kv-row">' +
        '<div class="kv-left">' +
        '<div class="kv-label">' + esc(t('fieldCardholder')) + '</div>' +
        '<div class="kv-val">' + esc(item.cardholderName || item.username || '—') + '</div>' +
        '</div>' +
        ((item.cardholderName || item.username) ? '<div class="kv-actions"><button type="button" class="mini-btn" data-detail-copy="cardholder">' + esc(t('btnCopy')) + '</button></div>' : '') +
        '</div>';

      primaryCardRows +=
        '<div class="kv-row">' +
        '<div class="kv-left">' +
        '<div class="kv-label">' + esc(t('fieldCardNumber')) + (brandName ? ' <span class="atelier-pill pill-mu">' + esc(brandName) + '</span>' : '') + '</div>' +
        '<div class="kv-val mono" id="detailCardNumVal">•••• •••• •••• ' + esc(l4) + '</div>' +
        '</div>' +
        '<div class="kv-actions">' +
        '<button type="button" class="mini-btn" data-detail-reveal="cardnum" aria-pressed="false">' + esc(t('detailReveal')) + '</button>' +
        '<button type="button" class="mini-btn" data-detail-copy="cardnum">' + esc(t('btnCopy')) + '</button>' +
        '</div>' +
        '</div>';

      primaryCardRows +=
        '<div class="kv-row">' +
        '<div class="kv-left">' +
        '<div class="kv-label">' + esc(t('detailCardExpiryCvv')) + '</div>' +
        '<div class="kv-val mono" id="detailCardSecVal">' + esc(item.cardExpiry || '—') + ' · CVV •••' + (item.cardPin ? ' · PIN ••••' : '') + '</div>' +
        '</div>' +
        '<div class="kv-actions">' +
        '<button type="button" class="mini-btn" data-detail-reveal="cardsec" aria-pressed="false">' + esc(t('detailReveal')) + '</button>' +
        '<button type="button" class="mini-btn" data-detail-copy="cvv">CVV</button>' +
        '</div>' +
        '</div>';
    } else if (type === 'note') {
      primaryCardRows +=
        '<div class="kv-row">' +
        '<div class="kv-left">' +
        '<div class="kv-label">' + esc(t('fieldSecureNoteContent')) + '</div>' +
        '<div class="note-pre" id="detailNoteVal">••••••••••••••••••••••••••••••••\n••••••••••••••••••••</div>' +
        '</div>' +
        '<div class="kv-actions">' +
        '<button type="button" class="mini-btn" data-detail-reveal="note" aria-pressed="false">' + esc(t('detailReveal')) + '</button>' +
        '<button type="button" class="mini-btn" data-detail-copy="note">' + esc(t('btnCopy')) + '</button>' +
        '</div>' +
        '</div>';
    } else if (type === 'ssh_key') {
      primaryCardRows +=
        '<div class="kv-row">' +
        '<div class="kv-left">' +
        '<div class="kv-label">' + esc(t('fieldSshAlg')) + ' <span class="atelier-pill pill-sage">' + esc(t('detailSshAgentActive')) + '</span></div>' +
        '<div class="kv-val mono">' + esc(item.sshKeyType || item.sshAlgorithm || 'Ed25519') + '</div>' +
        '</div>' +
        '</div>';

      if (item.sshPublicKey) {
        primaryCardRows +=
          '<div class="kv-row">' +
          '<div class="kv-left">' +
          '<div class="kv-label">' + esc(t('fieldSshPubKey')) + '</div>' +
          '<div class="kv-val mono">' + esc(item.sshPublicKey) + '</div>' +
          '</div>' +
          '<div class="kv-actions"><button type="button" class="mini-btn" data-detail-copy="sshpub">' + esc(t('btnCopy')) + '</button></div>' +
          '</div>';
      }

      if (item.sshPrivateKey) {
        primaryCardRows +=
          '<div class="kv-row">' +
          '<div class="kv-left">' +
          '<div class="kv-label">' + esc(t('fieldSshPrivKey')) + '</div>' +
          '<div class="note-pre" id="detailSshPrivVal">-----BEGIN OPENSSH PRIVATE KEY-----\n••••••••••••••••••••••••••••••••\n-----END OPENSSH PRIVATE KEY-----</div>' +
          '</div>' +
          '<div class="kv-actions">' +
          '<button type="button" class="mini-btn" data-detail-reveal="sshpriv" aria-pressed="false">' + esc(t('detailReveal')) + '</button>' +
          '<button type="button" class="mini-btn" data-detail-copy="sshpriv">' + esc(t('btnCopy')) + '</button>' +
          '</div>' +
          '</div>';
      }
    } else if (type === 'passkey') {
      primaryCardRows +=
        '<div class="kv-row">' +
        '<div class="kv-left">' +
        '<div class="kv-label">' + esc(t('fieldUser')) + '</div>' +
        '<div class="kv-val">' + esc(item.passkeyUserName || item.username || '—') + '</div>' +
        '</div>' +
        (item.passkeyUserName ? '<div class="kv-actions"><button type="button" class="mini-btn" data-detail-copy="pkuser">' + esc(t('btnCopy')) + '</button></div>' : '') +
        '</div>';

      primaryCardRows +=
        '<div class="kv-row">' +
        '<div class="kv-left">' +
        '<div class="kv-label">' + esc(t('detailPasskeyRpLabel')) + '</div>' +
        '<div class="kv-val"><span style="font-family:var(--mono)">' + esc(item.passkeyRpId || '—') + '</span> · ' + esc(t('passkeySignCountLabel')) + ': <span style="font-family:var(--mono);font-variant-numeric:tabular-nums">' + esc(String(Number(item.passkeySignCount || 0))) + '</span></div>' +
        '</div>' +
        '<div class="kv-actions">' +
        '<span class="atelier-pill pill-sage">' + esc(getPasskeyAlgLabel(item.passkeyAlg)) + '</span>' +
        '<span class="atelier-pill pill-mu">' + esc(t('detailPasskeyLocalBadge')) + '</span>' +
        '</div>' +
        '</div>';
    }

    let secondaryRows = '';

    if (item.url || (type === 'ssh_key' && item.sshFingerprint)) {
      const displayUrl = type === 'ssh_key' ? item.sshFingerprint : item.url;
      const urlLabel = type === 'ssh_key' ? t('detailFingerprintLabel') : t('detailUrlLabel');
      secondaryRows +=
        '<div class="kv-row">' +
        '<div class="kv-left">' +
        '<div class="kv-label">' + esc(urlLabel) + (isHttp ? ' <span class="atelier-pill pill-amber">' + esc(t('pillInsecureHttp')) + '</span>' : '') + '</div>' +
        '<div class="kv-val ' + (type === 'ssh_key' ? 'mono ' : '') + (isHttp ? 'url-http' : 'url-safe') + '">' + esc(displayUrl) + '</div>' +
        '</div>' +
        '<div class="kv-actions">' +
        (hasOpenUrl ? '<button type="button" class="mini-btn" data-detail-open-url="1">' + esc(t('detailOpenUrl')) + '</button>' : '') +
        '<button type="button" class="mini-btn" data-detail-copy="url">' + esc(t('btnCopy')) + '</button>' +
        '</div>' +
        '</div>';
    }

    if (Array.isArray(item.customFields) && item.customFields.length > 0) {
      item.customFields.forEach(function (cf, idx) {
        if (!cf) return;
        const cfKey = 'cf:' + idx;
        const isHidden = Boolean(cf.hidden);
        secondaryRows +=
          '<div class="kv-row">' +
          '<div class="kv-left">' +
          '<div class="kv-label">' + esc(cf.label || t('sectionCustomFields')) + '</div>' +
          '<div class="kv-val' + (isHidden ? ' mono' : '') + '" id="detailCfVal_' + idx + '">' + (isHidden ? '••••••••••••' : esc(cf.value || '—')) + '</div>' +
          '</div>' +
          '<div class="kv-actions">' +
          (isHidden ? '<button type="button" class="mini-btn" data-detail-reveal="' + cfKey + '" data-cf-idx="' + idx + '" aria-pressed="false">' + esc(t('detailReveal')) + '</button>' : '') +
          '<button type="button" class="mini-btn" data-detail-copy-cf="' + idx + '">' + esc(t('btnCopy')) + '</button>' +
          '</div>' +
          '</div>';
      });
    }

    if (Array.isArray(item.attachments) && item.attachments.length > 0) {
      item.attachments.forEach(function (att, idx) {
        if (!att) return;
        const sizeLabel = (ctx && typeof ctx.formatAttachmentSize === 'function')
          ? ctx.formatAttachmentSize(att.size)
          : ((Number(att.size) || 0) + ' B');
        secondaryRows +=
          '<div class="kv-row">' +
          '<div class="kv-left">' +
          '<div class="kv-label">' + esc(t('fieldAttachments')) + ' · ' + esc(sizeLabel) + '</div>' +
          '<div class="kv-val mono">' + esc(att.name || 'attachment.bin') + '</div>' +
          '</div>' +
          '<div class="kv-actions">' +
          '<button type="button" class="mini-btn" data-detail-save-att="' + idx + '">' + esc(t('btnSaveAttachment')) + '</button>' +
          '</div>' +
          '</div>';
      });
    }

    secondaryRows +=
      '<div class="kv-row">' +
      '<div class="kv-left">' +
      '<div class="kv-label">' + esc(t('fieldNote')) + '</div>' +
      '<div class="kv-val note-text">' + esc(item.note || '—') + '</div>' +
      '</div>' +
      '</div>';

    const histCount = Array.isArray(item.history) ? item.history.length : 0;
    let historyBlock = '';
    if (histCount > 0) {
      let histBody = '';
      if (historyOpen && Array.isArray(decryptedHistory)) {
        histBody = decryptedHistory.map(function (h, idx) {
          return (
            '<div class="hist-row">' +
            '<code id="detailHistPw_' + idx + '">' + esc(h.pw || '—') + '</code>' +
            '<div style="display:flex;align-items:center;gap:8px;flex-shrink:0;">' +
            '<span>' + esc(h.date || '') + '</span>' +
            '<button type="button" class="mini-btn" data-detail-copy-hist="' + idx + '">' + esc(t('btnCopy')) + '</button>' +
            '</div>' +
            '</div>'
          );
        }).join('');
      }
      historyBlock =
        '<button type="button" class="history-toggle" id="btnDetailHistToggle" aria-expanded="' + (historyOpen ? 'true' : 'false') + '">' +
        '<span>' + esc(t('detailHistoryToggle', { n: histCount })) + '</span>' +
        '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" style="transition:transform .12s ease;' + (historyOpen ? 'transform:rotate(180deg);' : '') + '"><polyline points="6 9 12 15 18 9"/></svg>' +
        '</button>' +
        '<div class="history-list' + (historyOpen ? ' open' : '') + '">' + histBody + '</div>';
    }

    const tagsHtml = Array.isArray(item.tags) && item.tags.length > 0
      ? '<span>· ' + item.tags.map(function (tg) { return '#' + esc(tg); }).join(' ') + '</span>'
      : '';

    pane.innerHTML =
      '<div class="detail-inner">' +
      (item.isDeleted
        ? '<div class="trash-banner">' +
          '<div>' +
          '<div class="trash-banner-text">' + esc(t('detailTrashBanner')) + '</div>' +
          (item.deletedAt ? '<div class="trash-banner-sub">' + esc(formatUpdatedDate({ updatedAt: item.deletedAt })) + '</div>' : '') +
          '</div>' +
          '<div class="trash-banner-actions">' +
          '<button type="button" class="act-btn-atelier primary" id="btnDetailRestore">' + esc(t('btnRestore')) + '</button>' +
          '<button type="button" class="act-btn-atelier danger" id="btnDetailPermDel">' + esc(t('btnPermDel')) + '</button>' +
          '</div>' +
          '</div>'
        : '') +
      '<div class="detail-head">' +
      '<div class="detail-id">' +
      '<div class="detail-emblem">' + getEntryEmblemHtml(item) + '</div>' +
      '<div>' +
      '<div class="detail-title">' + esc(item.site || '—') + '</div>' +
      '<div class="detail-sub">' +
      '<span>' + esc(getEntryTypeLabel(type)) + '</span>' +
      '<span>· ' + esc(catName) + '</span>' +
      tagsHtml +
      (item.reprompt ? '<span class="atelier-pill pill-sage">' + esc(t('badgeReprompt')) + '</span>' : '') +
      '</div>' +
      '</div>' +
      '</div>' +
      (!item.isDeleted
        ? '<div class="detail-btns">' +
          '<button type="button" class="act-btn-atelier' + (item.fav ? ' is-fav' : '') + '" id="btnDetailFav" aria-pressed="' + (item.fav ? 'true' : 'false') + '">' +
          (item.fav ? '★ ' : '☆ ') + esc(item.fav ? t('detailFavOn') : t('detailFavOff')) +
          '</button>' +
          (type !== 'passkey' ? '<button type="button" class="act-btn-atelier" id="btnDetailEdit">' + esc(t('btnEdit')) + '</button>' : '') +
          '<button type="button" class="act-btn-atelier danger" id="btnDetailTrash">' + esc(t('detailMoveTrash')) + '</button>' +
          '</div>'
        : '') +
      '</div>' +
      '<div class="atelier-card">' + primaryCardRows + '</div>' +
      '<div class="atelier-card">' + secondaryRows + historyBlock + '</div>' +
      '<div class="footer-meta">' +
      '<span>' + (updatedStr ? esc(t('detailUpdatedAt', { d: updatedStr })) : '') + '</span>' +
      '<span>' + esc(t('detailEncryptedLocal')) + '</span>' +
      '</div>' +
      '</div>';

    if (type === 'login' && item.totp && (!item.reprompt || totpUnlockedForId === item.id)) {
      startInlineTotp(item);
    } else {
      stopLiveTotp();
    }

    // Re-apply active reveals if any field was left revealed within timeout
    if (revealedFields.has('secret') && type === 'login') {
      ctx.memDecrypt(item.password).then(function (plain) {
        if (selectedId !== item.id || !revealedFields.has('secret')) return;
        const el = document.getElementById('detailSecretVal');
        if (el && ctx.renderSyntaxColoredPassword) ctx.renderSyntaxColoredPassword(el, plain);
        const btn = document.querySelector('[data-detail-reveal="secret"]');
        if (btn) { btn.textContent = t('detailHide'); btn.setAttribute('aria-pressed', 'true'); }
      });
    }
    if (revealedFields.has('cardnum') && type === 'card') {
      ctx.memDecrypt(item.cardNumber).then(function (plain) {
        if (selectedId !== item.id || !revealedFields.has('cardnum')) return;
        const el = document.getElementById('detailCardNumVal');
        if (el) el.textContent = plain || '—';
        const btn = document.querySelector('[data-detail-reveal="cardnum"]');
        if (btn) { btn.textContent = t('detailHide'); btn.setAttribute('aria-pressed', 'true'); }
      });
    }
    if (revealedFields.has('cardsec') && type === 'card') {
      Promise.all([ctx.memDecrypt(item.cardCvv), ctx.memDecrypt(item.cardPin)]).then(function (vals) {
        if (selectedId !== item.id || !revealedFields.has('cardsec')) return;
        const el = document.getElementById('detailCardSecVal');
        if (el) el.textContent = (item.cardExpiry || '—') + ' · CVV ' + (vals[0] || '—') + (vals[1] ? ' · PIN ' + vals[1] : '');
        const btn = document.querySelector('[data-detail-reveal="cardsec"]');
        if (btn) { btn.textContent = t('detailHide'); btn.setAttribute('aria-pressed', 'true'); }
      });
    }
    if (revealedFields.has('note') && type === 'note') {
      ctx.memDecrypt(item.secureNote).then(function (plain) {
        if (selectedId !== item.id || !revealedFields.has('note')) return;
        const el = document.getElementById('detailNoteVal');
        if (el) el.textContent = plain || '—';
        const btn = document.querySelector('[data-detail-reveal="note"]');
        if (btn) { btn.textContent = t('detailHide'); btn.setAttribute('aria-pressed', 'true'); }
      });
    }
    if (revealedFields.has('sshpriv') && type === 'ssh_key') {
      ctx.memDecrypt(item.sshPrivateKey).then(function (plain) {
        if (selectedId !== item.id || !revealedFields.has('sshpriv')) return;
        const el = document.getElementById('detailSshPrivVal');
        if (el) el.textContent = plain || '—';
        const btn = document.querySelector('[data-detail-reveal="sshpriv"]');
        if (btn) { btn.textContent = t('detailHide'); btn.setAttribute('aria-pressed', 'true'); }
      });
    }
  }

  function handlePaneClick(e) {
    if (!ctx) return;
    const item = lastFilteredList.find(function (x) { return x.id === selectedId; });
    if (!item) return;

    if (e.target.closest('#btnDetailFav')) {
      ctx.toggleFavoriteEntry(item.id);
      return;
    }
    if (e.target.closest('#btnDetailEdit')) {
      ctx.openAddModal(item.id);
      return;
    }
    if (e.target.closest('#btnDetailTrash')) {
      ctx.delEntry(item.id);
      return;
    }
    if (e.target.closest('#btnDetailRestore')) {
      ctx.restoreEntry(item.id);
      return;
    }
    if (e.target.closest('#btnDetailPermDel')) {
      ctx.permDelEntry(item.id);
      return;
    }
    if (e.target.closest('#btnDetailUnlockTotp')) {
      ctx.requireReprompt(item.id, function () {
        totpUnlockedForId = item.id;
        renderDetail(lastFilteredList);
      });
      return;
    }
    if (e.target.closest('#btnDetailCopyTotp')) {
      const digitsEl = document.getElementById('detailTotpDigits');
      const code = digitsEl ? digitsEl.textContent.replace(/\s+/g, '') : '';
      if (code && !code.includes('-')) {
        ctx.copySecure(code, t('toastTotpCopied'), 30000);
      }
      return;
    }
    if (e.target.closest('#btnDetailHistToggle')) {
      if (historyOpen) {
        historyOpen = false;
        decryptedHistory = null;
        renderDetail(lastFilteredList);
        return;
      }
      const openHistory = async function () {
        const list = Array.isArray(item.history) ? item.history : [];
        const resolved = await Promise.all(list.map(async function (h) {
          const pw = await ctx.memDecrypt(h.password);
          let dateStr = '';
          try {
            const ts = h.date || h.changedAt;
            if (ts) {
              dateStr = new Date(ts).toLocaleDateString(getLang() === 'en' ? 'en-US' : 'tr-TR');
            }
          } catch {}
          return { pw: pw, date: dateStr };
        }));
        if (selectedId !== item.id) return;
        decryptedHistory = resolved;
        historyOpen = true;
        renderDetail(lastFilteredList);
      };
      if (item.reprompt) {
        ctx.requireReprompt(item.id, openHistory);
      } else {
        openHistory();
      }
      return;
    }

    const openUrlBtn = e.target.closest('[data-detail-open-url]');
    if (openUrlBtn && item.url && /^https?:\/\//i.test(item.url.trim())) {
      if (ctx.openUrl) ctx.openUrl(item.url.trim());
      return;
    }

    const revealBtn = e.target.closest('[data-detail-reveal]');
    if (revealBtn) {
      const kind = revealBtn.getAttribute('data-detail-reveal');
      if (kind === 'secret') {
        revealIntoContainer(item, 'secret', 'detailSecretVal', item.password, { syntaxColor: true });
      } else if (kind === 'cardnum') {
        revealIntoContainer(item, 'cardnum', 'detailCardNumVal', item.cardNumber);
      } else if (kind === 'cardsec') {
        if (revealedFields.has('cardsec')) {
          setFieldRevealed('cardsec', false);
          renderDetail(lastFilteredList);
          return;
        }
        const doRevealCardSec = async function () {
          const vals = await Promise.all([ctx.memDecrypt(item.cardCvv), ctx.memDecrypt(item.cardPin)]);
          setFieldRevealed('cardsec', true);
          const el = document.getElementById('detailCardSecVal');
          if (el) {
            el.textContent = (item.cardExpiry || '—') + ' · CVV ' + (vals[0] || '—') + (vals[1] ? ' · PIN ' + vals[1] : '');
          }
          revealBtn.textContent = t('detailHide');
          revealBtn.setAttribute('aria-pressed', 'true');
        };
        if (item.reprompt) ctx.requireReprompt(item.id, doRevealCardSec);
        else doRevealCardSec();
      } else if (kind === 'note') {
        revealIntoContainer(item, 'note', 'detailNoteVal', item.secureNote);
      } else if (kind === 'sshpriv') {
        revealIntoContainer(item, 'sshpriv', 'detailSshPrivVal', item.sshPrivateKey);
      } else if (kind && kind.startsWith('cf:')) {
        const idx = parseInt(revealBtn.getAttribute('data-cf-idx'), 10);
        const cf = Array.isArray(item.customFields) ? item.customFields[idx] : null;
        if (cf) {
          revealIntoContainer(item, kind, 'detailCfVal_' + idx, cf.value);
        }
      }
      return;
    }

    const copyBtn = e.target.closest('[data-detail-copy]');
    if (copyBtn) {
      const target = copyBtn.getAttribute('data-detail-copy');
      if (target === 'username') {
        ctx.copySecure(item.username || '', t('toastCopiedDefault'), 30000);
      } else if (target === 'password') {
        ctx.copyPw(item.id);
      } else if (target === 'cardholder') {
        ctx.copySecure(item.cardholderName || item.username || '', t('toastCopiedDefault'), 30000);
      } else if (target === 'cardnum') {
        ctx.copyCardNum(item.id);
      } else if (target === 'cvv') {
        ctx.copyCardCvv(item.id);
      } else if (target === 'note') {
        ctx.copyNote(item.id);
      } else if (target === 'sshpub') {
        ctx.copySshPub(item.id);
      } else if (target === 'sshpriv') {
        const doCopyPriv = async function () {
          const priv = await ctx.memDecrypt(item.sshPrivateKey);
          if (priv) await ctx.copySecure(priv, t('toastCopiedDefault'), 30000);
        };
        if (item.reprompt) ctx.requireReprompt(item.id, doCopyPriv);
        else doCopyPriv();
      } else if (target === 'pkuser') {
        ctx.copySecure(item.passkeyUserName || '', t('toastCopiedDefault'), 30000);
      } else if (target === 'url') {
        const val = (item.type === 'ssh_key' ? item.sshFingerprint : item.url) || '';
        if (val) ctx.copySecure(val, t('toastCopiedDefault'), 30000);
      }
      return;
    }

    const copyCfBtn = e.target.closest('[data-detail-copy-cf]');
    if (copyCfBtn) {
      const idx = parseInt(copyCfBtn.getAttribute('data-detail-copy-cf'), 10);
      const cf = Array.isArray(item.customFields) ? item.customFields[idx] : null;
      if (!cf) return;
      const doCopyCf = async function () {
        const plain = cf.hidden ? await ctx.memDecrypt(cf.value) : String(cf.value || '');
        if (plain) await ctx.copySecure(plain, t('toastCopiedDefault'), 30000);
      };
      if (cf.hidden && item.reprompt) ctx.requireReprompt(item.id, doCopyCf);
      else doCopyCf();
      return;
    }

    const saveAttBtn = e.target.closest('[data-detail-save-att]');
    if (saveAttBtn) {
      const idx = parseInt(saveAttBtn.getAttribute('data-detail-save-att'), 10);
      const att = Array.isArray(item.attachments) ? item.attachments[idx] : null;
      if (!att || typeof ctx.saveAttachmentFile !== 'function') return;
      const doSaveAtt = async function () {
        try {
          const plainB64 = await ctx.memDecrypt(att.data);
          if (!plainB64) {
            ctx.toast(t('attSaveFailedToast'));
            return;
          }
          const res = await ctx.saveAttachmentFile({
            name: att.name,
            dataBase64: plainB64,
            expectedSha256: att.sha256 || '',
          });
          if (res && res.ok) ctx.toast(t('attSavedToast'));
          else if (res && !res.canceled) ctx.toast(t('attSaveFailedToast'));
        } catch {
          ctx.toast(t('attSaveFailedToast'));
        }
      };
      if (item.reprompt) ctx.requireReprompt(item.id, doSaveAtt);
      else doSaveAtt();
      return;
    }

    const copyHistBtn = e.target.closest('[data-detail-copy-hist]');
    if (copyHistBtn && Array.isArray(decryptedHistory)) {
      const idx = parseInt(copyHistBtn.getAttribute('data-detail-copy-hist'), 10);
      const h = decryptedHistory[idx];
      if (h && h.pw) ctx.copySecure(h.pw, t('toastPwCopied'), 45000);
    }
  }

  function handleTagClick(e) {
    if (!ctx) return;
    const pill = e.target.closest('[data-atelier-tag]');
    if (!pill) return;
    const tag = pill.getAttribute('data-atelier-tag');
    activeTag = activeTag === tag ? null : tag;

    const curView = ctx.getCurView();
    if (curView === 'health' || curView === 'io' || curView === 'settings' || curView === 'security' || curView === 'trash') {
      ctx.setView('all', document.getElementById('nav-all'), true);
    } else {
      ctx.renderList();
    }
  }

  function selectEntry(id) {
    if (!id) return;
    if (selectedId !== id) {
      selectedId = id;
      resetEntryTransientState();
    }
    const cards = document.querySelectorAll('#pwList .pw-card');
    cards.forEach(function (card) {
      card.classList.toggle('active', card.getAttribute('data-id') === id);
    });
    renderDetail(lastFilteredList);
  }

  function clearOnLock() {
    resetEntryTransientState();
    selectedId = null;
    activeTag = null;
    lastFilteredList = [];
    lastScoreMap = new Map();
    lastHealthMetrics = null;

    const pane = document.getElementById('entryDetailPane');
    if (pane) pane.innerHTML = '';

    const tagSec = document.getElementById('tagNavSection');
    const tagWrap = document.getElementById('tagFilters');
    if (tagWrap) tagWrap.innerHTML = '';
    if (tagSec) tagSec.style.display = 'none';

    document.querySelectorAll('[data-nav-count]').forEach(function (el) {
      el.textContent = '0';
    });

    const badgeEl = document.getElementById('sideHealthBadge');
    if (badgeEl) {
      badgeEl.textContent = '0';
      badgeEl.style.display = 'none';
    }
  }

  function updateShortcutBadge() {
    const kbd = document.getElementById('searchKbd');
    if (!kbd) return;
    const isMac = typeof navigator !== 'undefined' && /Mac|iPhone|iPad/i.test(navigator.platform || navigator.userAgent || '');
    kbd.textContent = isMac ? '⌘K' : 'Ctrl+K';
  }

  function onLanguageChanged() {
    updateShortcutBadge();
    if (!ctx) return;
    const allEntries = ctx.getEntries();
    if (allEntries && allEntries.length >= 0) {
      updateSidebarState();
      renderSubbar(lastFilteredList);
      if (document.getElementById('entryDetailPane')?.innerHTML) {
        renderDetail(lastFilteredList);
      }
    }
  }

  function init(callbacks) {
    ctx = callbacks;
    updateShortcutBadge();
    const detailPane = document.getElementById('entryDetailPane');
    if (detailPane && !detailPane.__atelierBound) {
      detailPane.addEventListener('click', handlePaneClick);
      detailPane.__atelierBound = true;
    }
    const tagWrap = document.getElementById('tagFilters');
    if (tagWrap && !tagWrap.__atelierBound) {
      tagWrap.addEventListener('click', handleTagClick);
      tagWrap.__atelierBound = true;
    }
  }

  window.FuinAtelierInspector = {
    init: init,
    getSelectedId: function () { return selectedId; },
    selectEntry: selectEntry,
    getSortMode: function () { return sortMode; },
    setSortMode: function (mode) {
      sortMode = (mode === 'name' || mode === 'security') ? mode : 'recent';
    },
    getActiveTag: function () { return activeTag; },
    setActiveTag: function (tag) { activeTag = tag || null; },
    updateSidebarState: updateSidebarState,
    syncHealthMetrics: syncHealthMetrics,
    renderSubbar: renderSubbar,
    renderDetail: renderDetail,
    stopLiveTotp: stopLiveTotp,
    clearOnLock: clearOnLock,
    onLanguageChanged: onLanguageChanged,
  };
})(typeof window !== 'undefined' ? window : globalThis);
