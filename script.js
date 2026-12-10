/*
 * Secure Notes Vault — real client-side encryption with WebCrypto.
 *
 * How it works:
 *  - Your master password is run through PBKDF2-SHA256 (250,000 rounds,
 *    random 16-byte salt) to derive an AES-256-GCM key IN THIS BROWSER.
 *  - Every note (title + body + tags + favorite flag) is encrypted as a
 *    single JSON payload with a fresh random IV (AES-256-GCM).
 *  - Only ciphertext, the salt, and the IVs are ever stored
 *    (localStorage). The key and password live only in memory while
 *    the vault is unlocked, and are wiped on lock.
 *  - A verifier token ("is this the right password?") is stored
 *    encrypted, so wrong passwords are rejected without decrypting notes.
 *  - There is deliberately NO recovery backdoor: lose the password,
 *    lose the data. Export an encrypted backup to move devices.
 */
(function () {
  'use strict';

  var VAULT_KEY = 'secureNotesVaultV1';
  var PREFS_KEY = 'secureNotesPrefsV1';
  var PBKDF2_ITERATIONS = 250000;
  var VERIFIER_TEXT = 'SECURE_NOTES_VAULT_OK_V1';
  var APP_ID = 'secure-notes-vault';

  var cryptoReady = !!(window.crypto && window.crypto.subtle);

  /* ---------------- small helpers ---------------- */

  function $(id) { return document.getElementById(id); }

  function uid() {
    return Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
  }

  function bytesToB64(bytes) {
    var s = '';
    var chunk = 0x8000;
    for (var i = 0; i < bytes.length; i += chunk) {
      s += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
    }
    return btoa(s);
  }

  function b64ToBytes(b64) {
    var bin = atob(b64);
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }

  function randomBytes(n) {
    return window.crypto.getRandomValues(new Uint8Array(n));
  }

  function esc(text) {
    return String(text == null ? '' : text)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function formatBytes(n) {
    if (n < 1024) return n + ' B';
    return (n / 1024).toFixed(1) + ' KB';
  }

  function prettyDateTime(iso) {
    var d = new Date(iso);
    if (isNaN(d)) return '';
    return d.toLocaleString(undefined, { day: 'numeric', month: 'short', year: 'numeric', hour: 'numeric', minute: '2-digit' });
  }

  /* ---------------- crypto core ---------------- */

  function deriveKey(password, saltBytes) {
    return window.crypto.subtle
      .importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey'])
      .then(function (baseKey) {
        return window.crypto.subtle.deriveKey(
          { name: 'PBKDF2', salt: saltBytes, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
          baseKey,
          { name: 'AES-GCM', length: 256 },
          false,
          ['encrypt', 'decrypt']
        );
      });
  }

  function encryptText(key, plaintext) {
    var iv = randomBytes(12);
    return window.crypto.subtle
      .encrypt({ name: 'AES-GCM', iv: iv }, key, new TextEncoder().encode(plaintext))
      .then(function (cipher) {
        return { iv: bytesToB64(iv), data: bytesToB64(new Uint8Array(cipher)) };
      });
  }

  function decryptText(key, ivB64, dataB64) {
    return window.crypto.subtle
      .decrypt({ name: 'AES-GCM', iv: b64ToBytes(ivB64) }, key, b64ToBytes(dataB64))
      .then(function (plain) {
        return new TextDecoder().decode(plain);
      });
  }

  /* ---------------- storage ---------------- */

  function loadRecord() {
    try {
      var raw = localStorage.getItem(VAULT_KEY);
      return raw ? JSON.parse(raw) : null;
    } catch (e) { return null; }
  }

  function saveRecord(record) {
    try { localStorage.setItem(VAULT_KEY, JSON.stringify(record)); } catch (e) { showToast('Storage full or unavailable — export a backup.'); }
  }

  function loadPrefs() {
    try {
      var raw = localStorage.getItem(PREFS_KEY);
      var parsed = raw ? JSON.parse(raw) : {};
      return { autoLockMinutes: parsed.autoLockMinutes !== undefined ? Number(parsed.autoLockMinutes) : 5 };
    } catch (e) { return { autoLockMinutes: 5 }; }
  }

  function savePrefs() {
    try { localStorage.setItem(PREFS_KEY, JSON.stringify(prefs)); } catch (e) { /* ignore */ }
  }

  var prefs = loadPrefs();

  /* Session-only secrets — never persisted. */
  var session = { key: null, password: null, notes: [] };
  var selectedId = null;
  var editingNew = false;

  /* ---------------- elements ---------------- */

  var els = {
    lockScreen: $('lockScreen'), appScreen: $('appScreen'),
    lockIcon: $('lockIcon'), lockTitle: $('lockTitle'), lockSub: $('lockSub'),
    setupForm: $('setupForm'), unlockForm: $('unlockForm'),
    setupPassword: $('setupPassword'), setupConfirm: $('setupConfirm'), setupHint: $('setupHint'),
    setupError: $('setupError'), strengthFill: $('strengthFill'), strengthText: $('strengthText'),
    unlockPassword: $('unlockPassword'), unlockError: $('unlockError'), hintBox: $('hintBox'),
    cryptoError: $('cryptoError'),
    searchInput: $('searchInput'), filterSelect: $('filterSelect'),
    noteList: $('noteList'), notesEmpty: $('notesEmpty'),
    notesEmptyTitle: $('notesEmptyTitle'), notesEmptyText: $('notesEmptyText'),
    notesCount: $('notesCount'), storageInfo: $('storageInfo'),
    editorEmpty: $('editorEmpty'), editorForm: $('editorForm'),
    noteTitle: $('noteTitle'), noteBody: $('noteBody'), noteTags: $('noteTags'),
    noteFavorite: $('noteFavorite'), wordCount: $('wordCount'), noteDates: $('noteDates'),
    settingsModal: $('settingsModal'),
    currentPassword: $('currentPassword'), newPassword: $('newPassword'),
    confirmNewPassword: $('confirmNewPassword'), changePwError: $('changePwError'),
    strengthFill2: $('strengthFill2'), autoLockSelect: $('autoLockSelect'),
    confirmModal: $('confirmModal'), confirmTitle: $('confirmTitle'), confirmText: $('confirmText'),
    confirmYesBtn: $('confirmYesBtn'),
    toast: $('toast')
  };

  var toastTimer = null;
  function showToast(message) {
    els.toast.textContent = message;
    els.toast.hidden = false;
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { els.toast.hidden = true; }, 3400);
  }

  function showError(el, message) {
    if (!message) { el.hidden = true; el.textContent = ''; return; }
    el.textContent = message;
    el.hidden = false;
  }

  /* ---------------- password strength ---------------- */

  function strengthScore(pw) {
    if (!pw) return { score: 0, label: 'Use 12+ characters for a strong password.' };
    var score = 0;
    if (pw.length >= 8) score++;
    if (pw.length >= 12) score++;
    if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score++;
    if (/\d/.test(pw)) score++;
    if (/[^A-Za-z0-9]/.test(pw)) score++;
    var labels = ['Very weak — easily guessed.', 'Weak — add more characters.', 'Fair — getting better.', 'Good password.', 'Strong password.'];
    return { score: Math.min(score, 4), label: labels[Math.min(score, 4)] };
  }

  function paintStrength(inputEl, fillEl, textEl) {
    var s = strengthScore(inputEl.value);
    var colors = ['#fb7185', '#fb7185', '#f59e0b', '#a3e635', '#34d399'];
    var widths = [6, 25, 50, 75, 100];
    fillEl.style.width = widths[s.score] + '%';
    fillEl.style.background = colors[s.score];
    if (textEl) textEl.textContent = s.label;
  }

  els.setupPassword.addEventListener('input', function () { paintStrength(els.setupPassword, els.strengthFill, els.strengthText); });
  els.newPassword.addEventListener('input', function () { paintStrength(els.newPassword, els.strengthFill2, null); });

  document.querySelectorAll('[data-eye]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var input = $(btn.getAttribute('data-eye'));
      var show = input.type === 'password';
      input.type = show ? 'text' : 'password';
      btn.textContent = show ? 'Hide' : 'Show';
    });
  });

  /* ---------------- lock screen management ---------------- */

  function refreshLockScreen() {
    var record = loadRecord();
    if (record) {
      els.setupForm.hidden = true;
      els.unlockForm.hidden = false;
      els.lockIcon.textContent = '🔒';
      els.lockTitle.textContent = 'Vault locked';
      els.lockSub.textContent = 'Enter your master password to decrypt your notes. The key is derived in this browser — it is never sent anywhere.';
      if (record.hint) {
        els.hintBox.hidden = false;
        els.hintBox.textContent = 'Hint: ' + record.hint;
      } else {
        els.hintBox.hidden = true;
      }
      setTimeout(function () { els.unlockPassword.focus(); }, 30);
    } else {
      els.setupForm.hidden = false;
      els.unlockForm.hidden = true;
      els.lockIcon.textContent = '🔐';
      els.lockTitle.textContent = 'Create your vault';
    }
  }

  function shakeLockCard() {
    var card = document.querySelector('.lock-card');
    if (!card) return;
    card.classList.remove('shake');
    void card.offsetWidth;
    card.classList.add('shake');
  }

  /* ---------------- setup / unlock ---------------- */

  els.setupForm.addEventListener('submit', function (e) {
    e.preventDefault();
    if (!cryptoReady) return;
    var pw = els.setupPassword.value;
    var confirm = els.setupConfirm.value;
    if (pw.length < 8) { showError(els.setupError, 'Password must be at least 8 characters.'); return; }
    if (pw !== confirm) { showError(els.setupError, 'Passwords do not match.'); shakeLockCard(); return; }
    showError(els.setupError, '');
    var btn = $('setupBtn');
    btn.disabled = true;
    btn.textContent = 'Creating vault…';

    var salt = randomBytes(16);
    deriveKey(pw, salt)
      .then(function (key) {
        return encryptText(key, VERIFIER_TEXT).then(function (enc) {
          var record = {
            app: APP_ID,
            version: 1,
            createdAt: new Date().toISOString(),
            salt: bytesToB64(salt),
            verifierIv: enc.iv,
            verifierData: enc.data,
            hint: els.setupHint.value.trim(),
            notes: []
          };
          saveRecord(record);
          session.key = key;
          session.password = pw;
          session.notes = [];
          els.setupPassword.value = '';
          els.setupConfirm.value = '';
          els.setupHint.value = '';
          enterVault();
          showToast('Vault created and unlocked. Welcome!');
        });
      })
      .catch(function () {
        showError(els.setupError, 'Could not create the vault in this browser.');
      })
      .then(function () {
        btn.disabled = false;
        btn.textContent = 'Create Vault';
      });
  });

  els.unlockForm.addEventListener('submit', function (e) {
    e.preventDefault();
    if (!cryptoReady) return;
    var record = loadRecord();
    if (!record) { refreshLockScreen(); return; }
    var pw = els.unlockPassword.value;
    var btn = $('unlockBtn');
    btn.disabled = true;
    btn.textContent = 'Decrypting…';
    showError(els.unlockError, '');

    deriveKey(pw, b64ToBytes(record.salt))
      .then(function (key) {
        return decryptText(key, record.verifierIv, record.verifierData).then(function (text) {
          if (text !== VERIFIER_TEXT) throw new Error('bad verifier');
          return key;
        });
      })
      .then(function (key) {
        session.key = key;
        session.password = pw;
        return decryptAllNotes(record);
      })
      .then(function () {
        els.unlockPassword.value = '';
        enterVault();
      })
      .catch(function () {
        session.key = null;
        session.password = null;
        showError(els.unlockError, 'Wrong password — decryption failed. Check Caps Lock and try again.');
        shakeLockCard();
      })
      .then(function () {
        btn.disabled = false;
        btn.textContent = 'Unlock Vault';
      });
  });

  function decryptAllNotes(record) {
    var jobs = (record.notes || []).map(function (rec) {
      return decryptText(session.key, rec.iv, rec.data).then(function (plain) {
        var obj = JSON.parse(plain);
        return {
          id: rec.id,
          title: obj.title || 'Untitled',
          body: obj.body || '',
          tags: Array.isArray(obj.tags) ? obj.tags : [],
          favorite: !!obj.favorite,
          createdAt: rec.createdAt,
          updatedAt: rec.updatedAt
        };
      });
    });
    return Promise.all(jobs.map(function (p) {
      return p.catch(function () { return null; });
    })).then(function (notes) {
      var ok = notes.filter(Boolean);
      session.notes = ok;
      if (ok.length !== notes.length) {
        setTimeout(function () { showToast('Some notes could not be decrypted and were skipped.'); }, 400);
      }
    });
  }

  function enterVault() {
    els.lockScreen.hidden = true;
    els.appScreen.hidden = false;
    selectedId = null;
    editingNew = false;
    els.editorForm.hidden = true;
    els.editorEmpty.hidden = false;
    els.autoLockSelect.value = String(prefs.autoLockMinutes);
    renderNotes();
    resetIdleTimer();
    setTimeout(function () { els.searchInput.focus(); }, 30);
  }

  function lockVault(reason) {
    session.key = null;
    session.password = null;
    session.notes = [];
    selectedId = null;
    editingNew = false;
    stopIdleTimer();
    els.appScreen.hidden = true;
    els.lockScreen.hidden = false;
    els.settingsModal.hidden = true;
    els.confirmModal.hidden = true;
    els.editorForm.hidden = true;
    els.editorEmpty.hidden = false;
    refreshLockScreen();
    if (reason === 'timeout') showToast('Vault auto-locked after inactivity.');
    else if (reason === 'manual') showToast('Vault locked.');
  }

  $('lockBtn').addEventListener('click', function () { lockVault('manual'); });

  /* ---------------- idle auto-lock ---------------- */

  var idleTimer = null;
  function stopIdleTimer() {
    if (idleTimer) { clearTimeout(idleTimer); idleTimer = null; }
  }
  function resetIdleTimer() {
    stopIdleTimer();
    if (!session.key) return;
    var mins = Number(prefs.autoLockMinutes) || 0;
    if (mins > 0) {
      idleTimer = setTimeout(function () { lockVault('timeout'); }, mins * 60 * 1000);
    }
  }
  ['pointerdown', 'keydown'].forEach(function (evt) {
    document.addEventListener(evt, function () {
      if (session.key) resetIdleTimer();
    }, { passive: true });
  });

  /* ---------------- notes rendering ---------------- */

  function sortedNotes() {
    return session.notes.slice().sort(function (a, b) {
      return a.updatedAt < b.updatedAt ? 1 : a.updatedAt > b.updatedAt ? -1 : 0;
    });
  }

  function visibleNotes() {
    var q = els.searchInput.value.trim().toLowerCase();
    var favOnly = els.filterSelect.value === 'fav';
    return sortedNotes().filter(function (n) {
      if (favOnly && !n.favorite) return false;
      if (!q) return true;
      var hay = (n.title + ' ' + n.body + ' ' + n.tags.join(' ')).toLowerCase();
      return hay.indexOf(q) !== -1;
    });
  }

  function renderNotes() {
    var notes = visibleNotes();
    els.noteList.innerHTML = '';

    notes.forEach(function (n) {
      var li = document.createElement('li');
      li.className = 'note-item' + (n.id === selectedId ? ' selected' : '');
      li.setAttribute('data-id', n.id);
      li.setAttribute('tabindex', '0');
      li.setAttribute('role', 'button');

      var head = document.createElement('div');
      head.className = 'note-item-head';
      var title = document.createElement('span');
      title.className = 'note-item-title';
      title.textContent = n.title || 'Untitled';
      head.appendChild(title);
      if (n.favorite) {
        var star = document.createElement('span');
        star.className = 'fav-star';
        star.textContent = '★';
        head.appendChild(star);
      }

      var preview = document.createElement('div');
      preview.className = 'note-item-preview';
      preview.textContent = (n.body || '').replace(/\s+/g, ' ').trim() || '—';

      var meta = document.createElement('div');
      meta.className = 'note-item-meta';
      var date = document.createElement('span');
      date.textContent = prettyDateTime(n.updatedAt);
      meta.appendChild(date);
      n.tags.forEach(function (tag) {
        var chip = document.createElement('span');
        chip.className = 'note-tag';
        chip.textContent = tag;
        meta.appendChild(chip);
      });

      li.appendChild(head);
      li.appendChild(preview);
      li.appendChild(meta);
      els.noteList.appendChild(li);
    });

    var total = session.notes.length;
    var favs = session.notes.filter(function (n) { return n.favorite; }).length;
    els.notesCount.textContent = total
      ? notes.length + ' shown · ' + total + ' encrypted note(s) · ' + favs + ' favorite(s)'
      : '';

    var record = loadRecord();
    var size = record ? JSON.stringify(record).length : 0;
    els.storageInfo.textContent = 'Encrypted storage in this browser: ' + formatBytes(size);

    if (!total) {
      els.notesEmpty.hidden = false;
      els.notesEmptyTitle.textContent = 'No notes yet';
      els.notesEmptyText.textContent = 'Create your first encrypted note below.';
    } else if (!notes.length) {
      els.notesEmpty.hidden = false;
      els.notesEmptyTitle.textContent = 'No matches';
      els.notesEmptyText.textContent = 'Try a different search or filter.';
    } else {
      els.notesEmpty.hidden = true;
    }
  }

  els.noteList.addEventListener('click', function (e) {
    var item = e.target.closest ? e.target.closest('.note-item') : null;
    if (item) selectNote(item.getAttribute('data-id'));
  });
  els.noteList.addEventListener('keydown', function (e) {
    if (e.key !== 'Enter') return;
    var item = e.target.closest ? e.target.closest('.note-item') : null;
    if (item) selectNote(item.getAttribute('data-id'));
  });

  els.searchInput.addEventListener('input', renderNotes);
  els.filterSelect.addEventListener('change', renderNotes);

  /* ---------------- editor ---------------- */

  function updateWordCount() {
    var words = els.noteBody.value.trim() ? els.noteBody.value.trim().split(/\s+/).length : 0;
    els.wordCount.textContent = words + (words === 1 ? ' word' : ' words') + ' · ' + els.noteBody.value.length + ' characters';
  }
  els.noteBody.addEventListener('input', updateWordCount);

  function showEditor() {
    els.editorEmpty.hidden = true;
    els.editorForm.hidden = false;
  }

  function selectNote(id) {
    var note = session.notes.find(function (n) { return n.id === id; });
    if (!note) return;
    selectedId = id;
    editingNew = false;
    els.noteTitle.value = note.title || '';
    els.noteBody.value = note.body || '';
    els.noteTags.value = (note.tags || []).join(', ');
    els.noteFavorite.checked = !!note.favorite;
    els.noteDates.textContent = 'Created ' + prettyDateTime(note.createdAt) + ' · Updated ' + prettyDateTime(note.updatedAt);
    updateWordCount();
    showEditor();
    renderNotes();
  }

  function startNewNote() {
    selectedId = null;
    editingNew = true;
    els.noteTitle.value = '';
    els.noteBody.value = '';
    els.noteTags.value = '';
    els.noteFavorite.checked = false;
    els.noteDates.textContent = 'New note — not saved yet';
    updateWordCount();
    showEditor();
    renderNotes();
    setTimeout(function () { els.noteTitle.focus(); }, 30);
  }

  $('newNoteBtn').addEventListener('click', startNewNote);

  $('cancelEditBtn').addEventListener('click', function () {
    if (selectedId && !editingNew) selectNote(selectedId);
    else {
      editingNew = false;
      els.editorForm.hidden = true;
      els.editorEmpty.hidden = false;
      renderNotes();
    }
  });

  els.editorForm.addEventListener('submit', function (e) {
    e.preventDefault();
    if (!session.key) return;
    var plain = {
      title: els.noteTitle.value.trim() || 'Untitled',
      body: els.noteBody.value,
      tags: els.noteTags.value.split(',').map(function (t) { return t.trim(); }).filter(Boolean),
      favorite: els.noteFavorite.checked
    };
    var now = new Date().toISOString();
    var existing = editingNew ? null : session.notes.find(function (n) { return n.id === selectedId; });

    encryptText(session.key, JSON.stringify(plain)).then(function (enc) {
      var record = loadRecord();
      var rec;
      if (existing) {
        rec = record.notes.find(function (r) { return r.id === existing.id; });
        rec.iv = enc.iv;
        rec.data = enc.data;
        rec.updatedAt = now;
        existing.title = plain.title;
        existing.body = plain.body;
        existing.tags = plain.tags;
        existing.favorite = plain.favorite;
        existing.updatedAt = now;
      } else {
        rec = { id: uid(), createdAt: now, updatedAt: now, iv: enc.iv, data: enc.data };
        record.notes.push(rec);
        session.notes.push(Object.assign({ id: rec.id, createdAt: now, updatedAt: now }, plain));
        selectedId = rec.id;
      }
      editingNew = false;
      saveRecord(record);
      showToast('Saved — encrypted 🔒');
      selectNote(selectedId);
    }).catch(function () {
      showToast('Encryption failed in this browser.');
    });
  });

  /* ---------------- confirm modal ---------------- */

  var pendingConfirm = null;
  function openConfirm(title, text, yesLabel, action) {
    pendingConfirm = action;
    els.confirmTitle.textContent = title;
    els.confirmText.textContent = text;
    els.confirmYesBtn.textContent = yesLabel || 'Yes';
    els.confirmModal.hidden = false;
  }
  function closeConfirm() {
    els.confirmModal.hidden = true;
    pendingConfirm = null;
  }
  $('confirmCancelBtn').addEventListener('click', closeConfirm);
  els.confirmModal.addEventListener('click', function (e) { if (e.target === els.confirmModal) closeConfirm(); });
  els.confirmYesBtn.addEventListener('click', function () {
    if (!pendingConfirm) return;
    var action = pendingConfirm;
    closeConfirm();
    if (action.type === 'deleteNote') {
      var record = loadRecord();
      record.notes = record.notes.filter(function (r) { return r.id !== action.id; });
      saveRecord(record);
      session.notes = session.notes.filter(function (n) { return n.id !== action.id; });
      selectedId = null;
      editingNew = false;
      els.editorForm.hidden = true;
      els.editorEmpty.hidden = false;
      renderNotes();
      showToast('Note deleted.');
    } else if (action.type === 'wipe') {
      try { localStorage.removeItem(VAULT_KEY); } catch (e) {}
      session.key = null;
      session.password = null;
      session.notes = [];
      els.appScreen.hidden = true;
      els.lockScreen.hidden = false;
      els.settingsModal.hidden = true;
      refreshLockScreen();
      showToast('Vault wiped. Create a new one whenever you like.');
    } else if (action.type === 'import') {
      saveRecord(action.record);
      session.key = null;
      session.password = null;
      session.notes = [];
      els.appScreen.hidden = true;
      els.lockScreen.hidden = false;
      els.settingsModal.hidden = true;
      refreshLockScreen();
      showToast('Backup imported — unlock with that vault\'s password.');
    }
  });

  $('deleteNoteBtn').addEventListener('click', function () {
    if (!selectedId || editingNew) return;
    var note = session.notes.find(function (n) { return n.id === selectedId; });
    openConfirm('Delete note?', 'Delete "' + (note ? note.title : 'this note') + '" permanently? This cannot be undone.', 'Delete note', { type: 'deleteNote', id: selectedId });
  });

  /* ---------------- settings ---------------- */

  $('settingsBtn').addEventListener('click', function () {
    els.settingsModal.hidden = false;
    els.autoLockSelect.value = String(prefs.autoLockMinutes);
  });
  $('settingsCloseBtn').addEventListener('click', function () { els.settingsModal.hidden = true; });
  els.settingsModal.addEventListener('click', function (e) { if (e.target === els.settingsModal) els.settingsModal.hidden = true; });

  els.autoLockSelect.addEventListener('change', function () {
    prefs.autoLockMinutes = Number(els.autoLockSelect.value) || 0;
    savePrefs();
    resetIdleTimer();
    showToast(prefs.autoLockMinutes > 0 ? 'Auto-lock set to ' + prefs.autoLockMinutes + ' minute(s).' : 'Auto-lock off.');
  });

  $('wipeBtn').addEventListener('click', function () {
    openConfirm('Wipe vault?', 'This permanently destroys the password and ALL encrypted notes in this browser. Export a backup first if you are unsure.', 'Wipe everything', { type: 'wipe' });
  });

  $('changePwForm').addEventListener('submit', function (e) {
    e.preventDefault();
    if (!session.key) return;
    var current = els.currentPassword.value;
    var next = els.newPassword.value;
    var confirm = els.confirmNewPassword.value;
    if (current !== session.password) { showError(els.changePwError, 'Current password is incorrect.'); return; }
    if (next.length < 8) { showError(els.changePwError, 'New password must be at least 8 characters.'); return; }
    if (next !== confirm) { showError(els.changePwError, 'New passwords do not match.'); return; }
    showError(els.changePwError, '');

    var record = loadRecord();
    var newSalt = randomBytes(16);
    deriveKey(next, newSalt).then(function (newKey) {
      return encryptText(newKey, VERIFIER_TEXT).then(function (verEnc) {
        var jobs = session.notes.map(function (n) {
          var plain = JSON.stringify({ title: n.title, body: n.body, tags: n.tags, favorite: n.favorite });
          return encryptText(newKey, plain).then(function (enc) {
            return { id: n.id, iv: enc.iv, data: enc.data };
          });
        });
        return Promise.all(jobs).then(function (encrypted) {
          encrypted.forEach(function (enc) {
            var rec = record.notes.find(function (r) { return r.id === enc.id; });
            if (rec) { rec.iv = enc.iv; rec.data = enc.data; }
          });
          record.salt = bytesToB64(newSalt);
          record.verifierIv = verEnc.iv;
          record.verifierData = verEnc.data;
          saveRecord(record);
          session.key = newKey;
          session.password = next;
          els.currentPassword.value = '';
          els.newPassword.value = '';
          els.confirmNewPassword.value = '';
          paintStrength(els.newPassword, els.strengthFill2, null);
          els.settingsModal.hidden = true;
          showToast('Password changed — all notes re-encrypted.');
        });
      });
    }).catch(function () {
      showError(els.changePwError, 'Could not change the password in this browser.');
    });
  });

  /* ---------------- export / import ---------------- */

  function downloadJSON(obj, filename) {
    var blob = new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' });
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  $('exportBtn').addEventListener('click', function () {
    var record = loadRecord();
    if (!record) return;
    var stamp = new Date().toISOString().slice(0, 10);
    downloadJSON(record, 'secure-notes-backup-' + stamp + '.json');
    showToast('Encrypted backup downloaded — keep it safe (it still needs your password).');
  });

  function handleImportFile(file) {
    if (!file) return;
    file.text().then(function (text) {
      var record;
      try { record = JSON.parse(text); } catch (e) { showToast('That file is not a valid backup JSON.'); return; }
      var valid = record && record.app === APP_ID && record.salt && record.verifierIv && record.verifierData && Array.isArray(record.notes);
      if (!valid) { showToast('That file does not look like a Secure Notes Vault backup.'); return; }
      var hasCurrent = !!loadRecord();
      openConfirm(
        'Import backup?',
        hasCurrent
          ? 'This replaces the vault currently in this browser with the imported one (' + record.notes.length + ' encrypted note(s)). Continue?'
          : 'Import this vault (' + record.notes.length + ' encrypted note(s)) into this browser? You will unlock it with its own password.',
        'Import backup',
        { type: 'import', record: record }
      );
    }).catch(function () { showToast('Could not read that file.'); });
  }

  $('importFileLocked').addEventListener('change', function (e) {
    handleImportFile(e.target.files && e.target.files[0]);
    e.target.value = '';
  });
  $('importFileUnlocked').addEventListener('change', function (e) {
    handleImportFile(e.target.files && e.target.files[0]);
    e.target.value = '';
  });

  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') {
      closeConfirm();
      if (!els.settingsModal.hidden) els.settingsModal.hidden = true;
    }
  });

  /* ---------------- init ---------------- */

  if (!cryptoReady) {
    els.cryptoError.hidden = false;
    $('setupBtn').disabled = true;
    $('unlockBtn').disabled = true;
  } else {
    paintStrength(els.setupPassword, els.strengthFill, els.strengthText);
  }
  refreshLockScreen();

  /* Test/automation hook */
  window.SecureVault = {
    isUnlocked: function () { return !!session.key; },
    getState: function () {
      return {
        unlocked: !!session.key,
        notes: session.notes.map(function (n) { return { id: n.id, title: n.title, favorite: n.favorite }; })
      };
    },
    lock: function () { lockVault('manual'); }
  };
})();
