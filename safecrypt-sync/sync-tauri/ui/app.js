const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

// ---- Toasts ----

const toastContainer = document.getElementById('toastContainer');

function showToast(message, type = 'success') {
  const toast = document.createElement('div');
  toast.className = `toast ${type}`;
  toast.textContent = message;
  toastContainer.appendChild(toast);
  requestAnimationFrame(() => toast.classList.add('show'));
  setTimeout(() => {
    toast.classList.remove('show');
    setTimeout(() => toast.remove(), 200);
  }, 3000);
}

// ---- Cloud providers ----
// Single source of truth for the scoped provider set (per the nc-iOS /
// ncryptor-lite reference — same "Works with your cloud storage" row,
// confirmed against ncryptor-lite's own SOURCES list) — drives both the
// welcome screen's icon row and the Add Remote type suggestions below.
// `type` is the rclone backend name; `icon` reuses ncryptor-lite's own
// provider artwork (assets/images/*-icon.png there) so both apps show
// the same logos.
// iCloud Drive appears in the reference but isn't included here: rclone
// has no native iCloud backend, and the reference app treats it as a
// local filesystem path rather than a remote — same as `local`, already
// covered by the always-available "local" option.
const CLOUD_PROVIDERS = [
  { type: 'dropbox',  label: 'Dropbox',      icon: 'assets/provider-dropbox.png' },
  { type: 'drive',    label: 'Google Drive', icon: 'assets/provider-drive.png' },
  { type: 'onedrive', label: 'OneDrive',     icon: 'assets/provider-onedrive.png' },
  { type: 'box',      label: 'Box',          icon: 'assets/provider-box.png' },
  { type: 'pcloud',   label: 'pCloud',       icon: 'assets/provider-pcloud.png' },
  { type: 'webdav',   label: 'WebDAV',       icon: 'assets/provider-webdav.png' },
  { type: 's3',       label: 'S3',           icon: 'assets/provider-s3.png' },
];

const remoteTypePresetsEl = document.getElementById('remoteTypePresets');
for (const type of ['local', ...CLOUD_PROVIDERS.map((p) => p.type)]) {
  const option = document.createElement('option');
  option.value = type;
  remoteTypePresetsEl.appendChild(option);
}

// ---- Welcome screen ----

// SafeConsole doesn't have its own logo asset yet (checked ncryptor-ios —
// no dedicated Hub/SafeConsole artwork exists there, only the MySafeConsole
// wordmark), so both cards share the MySafeConsole logo as a placeholder.
// Single constant so swapping in a real SafeConsole logo later is a
// one-line change instead of hunting down every place the path is used.
const MYSAFECONSOLE_LOGO_SRC = 'assets/mysafeconsole-logo.svg';
document.getElementById('mysafeconsoleCardLogo').src = MYSAFECONSOLE_LOGO_SRC;
document.getElementById('safeconsoleCardLogo').src = MYSAFECONSOLE_LOGO_SRC;

// The footer's "Works with your cloud storage" row is purely visual and
// matches the reference screenshot exactly (8 icons, iCloud Drive last) —
// it intentionally includes iCloud Drive even though CLOUD_PROVIDERS
// (above) doesn't, since iCloud isn't an Add Remote option (no rclone
// backend for it) but the reference still shows its icon here.
const WELCOME_PROVIDER_ICONS = [
  ...CLOUD_PROVIDERS,
  { label: 'iCloud Drive', icon: 'assets/provider-icloud.png' },
];

const welcomeProviderRow = document.getElementById('welcomeProviderRow');
for (const p of WELCOME_PROVIDER_ICONS) {
  const icon = document.createElement('img');
  icon.className = 'welcome-provider-icon';
  icon.src = p.icon;
  icon.alt = p.label;
  icon.title = p.label;
  welcomeProviderRow.appendChild(icon);
}

function dismissWelcomeScreen() {
  document.body.classList.add('welcome-dismissed');
}

document.querySelectorAll('[data-welcome-dismiss]').forEach((btn) => {
  // MySafeConsole / SafeConsole sign-in are not implemented yet (no
  // broker/server integration wired into sync-tauri) — dismiss into the
  // existing step UI rather than pretending to start a real auth flow.
  btn.addEventListener('click', dismissWelcomeScreen);
});

document.querySelectorAll('[data-welcome-learn-more]').forEach((btn) => {
  btn.addEventListener('click', () => {
    showToast('More information coming soon.', 'success');
  });
});

document.getElementById('welcomeSettingsBtn').addEventListener('click', () => {
  showToast('Settings are not available yet.', 'success');
});
document.getElementById('welcomeProfileBtn').addEventListener('click', () => {
  showToast('Account sign-in is not available yet.', 'success');
});

// ---- Step wizard ----

let mountSupported = false;
const stepTabs = document.querySelectorAll('.step-tab');
const stepPanels = document.querySelectorAll('.step-panel');

function showStep(n) {
  stepTabs.forEach((tab) => tab.classList.toggle('active', tab.dataset.step === String(n)));
  stepPanels.forEach((panel) => panel.classList.toggle('active', panel.dataset.step === String(n)));
}

stepTabs.forEach((tab) => {
  tab.addEventListener('click', () => showStep(tab.dataset.step));
});

document.querySelectorAll('.step-next').forEach((btn) => {
  btn.addEventListener('click', () => {
    const from = btn.dataset.goto;
    if (from === '1') showStep(mountSupported ? '2' : '4');
    else if (from === '2') showStep('4');
  });
});
// Remotes/Explorer aren't part of the linear Create-Vault → Mount →
// Transfer chain — they're reached by clicking their tabs directly.

function fillRemoteSelect(sel, remotes) {
  sel.innerHTML = '';
  if (!remotes || remotes.length === 0) {
    sel.innerHTML = '<option value="">(no remotes configured)</option>';
    return;
  }
  for (const r of remotes) {
    const opt = document.createElement('option');
    opt.value = r; opt.textContent = r;
    sel.appendChild(opt);
  }
}

async function loadRemotes() {
  const sel = document.getElementById('remote');
  const browseSel = document.getElementById('browseRemote');
  const manageSel = document.getElementById('remotesManageSelect');
  try {
    const remotes = await invoke('list_remotes');
    fillRemoteSelect(sel, remotes);
    fillRemoteSelect(browseSel, remotes);
    fillRemoteSelect(manageSel, remotes);
    if (remotes && remotes.length > 0) browseTo(remotes[0], '');
  } catch (e) {
    sel.innerHTML = '<option value="">failed to load remotes</option>';
    browseSel.innerHTML = '<option value="">failed to load remotes</option>';
    manageSel.innerHTML = '<option value="">failed to load remotes</option>';
    console.error(e);
  }
}
loadRemotes().then(updateDeleteRemoteBtn);

// ---- Add / Delete Remote ----

// Narrowed to the scoped provider set (CLOUD_PROVIDERS, above) plus
// `local` — sftp/ftp presets were dropped since they're outside that
// scope. This doesn't restrict what sync-core/rclone can actually talk
// to: typing any other rclone-supported type by hand still works
// (applyRemoteTypePreset() below just starts blank for it), it's only
// the autofilled preset list that's narrowed.
const OAUTH_TYPES = ['dropbox', 'drive', 'onedrive', 'box', 'pcloud'];

const REMOTE_TYPE_FIELDS = {
  local: [],
  s3: [
    { key: 'provider', placeholder: 'provider, e.g. AWS, Minio' },
    { key: 'access_key_id', placeholder: 'access key id' },
    { key: 'secret_access_key', placeholder: 'secret access key', secret: true },
    { key: 'region', placeholder: 'region (optional)' },
    { key: 'endpoint', placeholder: 'endpoint (optional)' },
  ],
  webdav: [
    { key: 'url', placeholder: 'https://...' },
    { key: 'vendor', placeholder: 'vendor, e.g. nextcloud, owncloud, other' },
    { key: 'user', placeholder: 'username' },
    { key: 'pass', placeholder: 'password', secret: true },
  ],
  ...Object.fromEntries(OAUTH_TYPES.map((type) => [
    type,
    [{ key: 'token', placeholder: `token JSON from \`rclone authorize ${type}\`` }],
  ])),
};

const remotesManageSelect = document.getElementById('remotesManageSelect');
const deleteRemoteBtn = document.getElementById('deleteRemoteBtn');
const remoteParamRowsEl = document.getElementById('remoteParamRows');
const newRemoteNameInput = document.getElementById('newRemoteName');
const newRemoteTypeInput = document.getElementById('newRemoteType');
const addParamRowBtn = document.getElementById('addParamRowBtn');
const createRemoteBtn = document.getElementById('createRemoteBtn');
const remoteStatusEl = document.getElementById('remoteStatus');

function addParamRow(key = '', value = '', placeholder = '', secret = false) {
  const row = document.createElement('div');
  row.className = 'param-row';

  const keyInput = document.createElement('input');
  keyInput.type = 'text';
  keyInput.className = 'param-key';
  keyInput.placeholder = 'field name';
  keyInput.value = key;

  const valueInput = document.createElement('input');
  valueInput.type = secret ? 'password' : 'text';
  valueInput.className = 'param-value';
  valueInput.placeholder = placeholder || 'value';
  valueInput.value = value;

  const removeBtn = document.createElement('button');
  removeBtn.type = 'button';
  removeBtn.className = 'param-remove';
  removeBtn.textContent = '✕';
  removeBtn.title = 'Remove field';
  removeBtn.addEventListener('click', () => row.remove());

  row.append(keyInput, valueInput, removeBtn);
  remoteParamRowsEl.appendChild(row);
  return row;
}

function applyRemoteTypePreset(type) {
  remoteParamRowsEl.innerHTML = '';
  const fields = REMOTE_TYPE_FIELDS[type];
  if (!fields) return; // unrecognized/custom type — start blank, user adds fields manually
  for (const f of fields) addParamRow(f.key, '', f.placeholder, !!f.secret);
}

newRemoteTypeInput.addEventListener('change', () => {
  applyRemoteTypePreset(newRemoteTypeInput.value.trim().toLowerCase());
});
addParamRowBtn.addEventListener('click', () => addParamRow());

function collectParams() {
  const params = {};
  for (const row of remoteParamRowsEl.querySelectorAll('.param-row')) {
    const key = row.querySelector('.param-key').value.trim();
    const value = row.querySelector('.param-value').value;
    if (key) params[key] = value;
  }
  return params;
}

createRemoteBtn.addEventListener('click', async () => {
  const name = newRemoteNameInput.value.trim();
  const remoteType = newRemoteTypeInput.value.trim();

  if (!name || !remoteType) {
    remoteStatusEl.textContent = 'fill in name and type';
    return;
  }

  const params = collectParams();
  remoteStatusEl.textContent = 'creating…';
  createRemoteBtn.disabled = true;

  try {
    await invoke('create_remote', { name, remoteType, params });
    showToast(`remote "${name}" created`);
    remoteStatusEl.textContent = '';
    newRemoteNameInput.value = '';
    newRemoteTypeInput.value = '';
    remoteParamRowsEl.innerHTML = '';
    await loadRemotes();
    remotesManageSelect.value = name;
    updateDeleteRemoteBtn();
  } catch (e) {
    remoteStatusEl.textContent = 'failed to create remote: ' + e;
  } finally {
    createRemoteBtn.disabled = false;
  }
});

function updateDeleteRemoteBtn() {
  deleteRemoteBtn.disabled = !remotesManageSelect.value;
}
remotesManageSelect.addEventListener('change', updateDeleteRemoteBtn);

deleteRemoteBtn.addEventListener('click', async () => {
  const name = remotesManageSelect.value;
  if (!name) return;
  if (!confirm(`Delete remote "${name}"? This only removes it from safesync.conf, not any files in it.`)) return;

  deleteRemoteBtn.disabled = true;
  try {
    await invoke('delete_remote', { name });
    showToast(`remote "${name}" deleted`);
    remoteStatusEl.textContent = '';
    await loadRemotes();
  } catch (e) {
    remoteStatusEl.textContent = 'failed to delete remote: ' + e;
  } finally {
    updateDeleteRemoteBtn();
  }
});

const startBtn = document.getElementById('start');
const chooseFolderBtn = document.getElementById('chooseFolder');
const localInput = document.getElementById('local');

chooseFolderBtn.addEventListener('click', async () => {
  const { open } = window.__TAURI__.dialog;
  const picked = await open({ directory: true, multiple: false, title: 'Choose a folder to back up' });
  if (picked) {
    localInput.value = Array.isArray(picked) ? picked[0] : picked;
  }
});

// ---- Remote subpath picker ----

const remotePathInput = document.getElementById('remotePath');
const browseSubpathBtn = document.getElementById('browseSubpathBtn');
const modalOverlay = document.getElementById('remotePathModalOverlay');
const modalRemoteName = document.getElementById('modalRemoteName');
const modalBreadcrumb = document.getElementById('modalBreadcrumb');
const modalBrowseList = document.getElementById('modalBrowseList');
const modalUpBtn = document.getElementById('modalUpBtn');
const modalUseFolderBtn = document.getElementById('modalUseFolderBtn');
const modalCloseBtn = document.getElementById('modalCloseBtn');

let modalRemote = '';
let modalPath = '';

function modalBrowseRow(entry) {
  const row = document.createElement('div');
  row.className = 'browse-row dir';
  const icon = document.createElement('span');
  icon.className = 'icon';
  icon.textContent = '📁';
  const name = document.createElement('span');
  name.className = 'name';
  name.textContent = entry.name;
  row.append(icon, name);
  row.addEventListener('click', () => modalBrowseTo(entry.path));
  return row;
}

async function modalBrowseTo(path) {
  modalPath = path;
  modalBreadcrumb.textContent = '/' + path;
  modalUpBtn.disabled = !path;
  modalBrowseList.innerHTML = '<div class="browse-status">loading…</div>';

  try {
    const entries = await invoke('browse_remote', { fsPath: `${modalRemote}:${path}` });
    const dirs = (entries || []).filter((e) => e.is_dir).sort((a, b) => a.name.localeCompare(b.name));
    if (dirs.length === 0) {
      modalBrowseList.innerHTML = '<div class="browse-empty">no subfolders here</div>';
      return;
    }
    modalBrowseList.innerHTML = '';
    for (const entry of dirs) modalBrowseList.appendChild(modalBrowseRow(entry));
  } catch (e) {
    modalBrowseList.innerHTML = '';
    const err = document.createElement('div');
    err.className = 'browse-status';
    err.textContent = 'failed to browse: ' + e;
    modalBrowseList.appendChild(err);
  }
}

function closeRemotePathModal() {
  modalOverlay.classList.remove('open');
}

browseSubpathBtn.addEventListener('click', () => {
  const remote = document.getElementById('remote').value;
  if (!remote) {
    alert('pick a remote first');
    return;
  }
  modalRemote = remote;
  modalRemoteName.textContent = remote;
  modalOverlay.classList.add('open');
  modalBrowseTo(remotePathInput.value.trim());
});

modalCloseBtn.addEventListener('click', closeRemotePathModal);
modalOverlay.addEventListener('click', (e) => {
  if (e.target === modalOverlay) closeRemotePathModal();
});
modalUpBtn.addEventListener('click', () => {
  const parts = modalPath.split('/').filter(Boolean);
  parts.pop();
  modalBrowseTo(parts.join('/'));
});
modalUseFolderBtn.addEventListener('click', () => {
  remotePathInput.value = modalPath;
  closeRemotePathModal();
});

// ---- Create Vault ----

const vaultLocationInput = document.getElementById('vaultLocation');
const vaultNameInput = document.getElementById('vaultName');
const vaultPasswordInput = document.getElementById('vaultPassword');
const chooseVaultLocationBtn = document.getElementById('chooseVaultLocation');
const createVaultBtn = document.getElementById('createVault');
const vaultStatusEl = document.getElementById('vaultStatus');

chooseVaultLocationBtn.addEventListener('click', async () => {
  const { open } = window.__TAURI__.dialog;
  const picked = await open({ directory: true, multiple: false, title: 'Choose where to create the vault' });
  if (picked) {
    vaultLocationInput.value = Array.isArray(picked) ? picked[0] : picked;
  }
});

function joinPath(dir, name) {
  const sep = dir.includes('\\') ? '\\' : '/';
  return dir.replace(/[\\/]+$/, '') + sep + name;
}

createVaultBtn.addEventListener('click', async () => {
  const location = vaultLocationInput.value.trim();
  const name = vaultNameInput.value.trim();
  const passphrase = vaultPasswordInput.value;

  if (!location || !name || !passphrase) {
    vaultStatusEl.textContent = 'fill in location, name and password';
    return;
  }

  const vaultPath = joinPath(location, name);
  vaultStatusEl.textContent = 'creating…';
  createVaultBtn.disabled = true;

  try {
    await invoke('create_vault', { path: vaultPath, passphrase });
    vaultStatusEl.textContent = `vault created at ${vaultPath}`;
    localInput.value = vaultPath; // ready to use as local-path in the backup flow below
    mountVaultPathInput.value = vaultPath; // ready to mount, if this build supports it
    showStep(mountSupported ? '2' : '4');
  } catch (e) {
    vaultStatusEl.textContent = 'failed to create vault: ' + e;
  } finally {
    createVaultBtn.disabled = false;
  }
});

// ---- Mount Vault (Windows only) ----

const step2Tab = document.getElementById('step2Tab');
const mountVaultPathInput = document.getElementById('mountVaultPath');
const mountPasswordInput = document.getElementById('mountPassword');
const chooseMountVaultBtn = document.getElementById('chooseMountVault');
const mountVaultBtn = document.getElementById('mountVaultBtn');
const unmountVaultBtn = document.getElementById('unmountVaultBtn');
const mountStatusEl = document.getElementById('mountStatus');

invoke('mount_supported').then((supported) => {
  mountSupported = supported;
  if (!supported) step2Tab.style.display = 'none'; // step 1's "Next" skips straight to step 4 (Transfer)
});

chooseMountVaultBtn.addEventListener('click', async () => {
  const { open } = window.__TAURI__.dialog;
  const picked = await open({ directory: true, multiple: false, title: 'Choose a vault to mount' });
  if (picked) {
    mountVaultPathInput.value = Array.isArray(picked) ? picked[0] : picked;
  }
});

mountVaultBtn.addEventListener('click', async () => {
  const vaultPath = mountVaultPathInput.value.trim();
  const passphrase = mountPasswordInput.value;

  if (!vaultPath || !passphrase) {
    mountStatusEl.textContent = 'fill in vault path and password';
    return;
  }

  mountStatusEl.textContent = 'mounting…';
  mountVaultBtn.disabled = true;

  try {
    const driveLetter = await invoke('mount_vault', { vaultPath, passphrase });
    mountStatusEl.textContent = `mounted at ${driveLetter}`;
    unmountVaultBtn.disabled = false;
    showStep('4');
  } catch (e) {
    mountStatusEl.textContent = 'failed to mount: ' + e;
    mountVaultBtn.disabled = false;
  }
});

unmountVaultBtn.addEventListener('click', async () => {
  unmountVaultBtn.disabled = true;
  try {
    await invoke('unmount_vault');
    mountStatusEl.textContent = 'unmounted';
    mountVaultBtn.disabled = false;
  } catch (e) {
    mountStatusEl.textContent = 'failed to unmount: ' + e;
    unmountVaultBtn.disabled = false;
  }
});

// ---- Transfer job table ----

const jobsBody = document.getElementById('jobsBody');
const jobsEmpty = document.getElementById('jobsEmpty');
const jobsTable = document.getElementById('jobsTable');
const filterBtns = document.querySelectorAll('.filter-btn');

const jobs = new Map(); // job_key -> { status, source, destination, row, els }
let currentFilter = 'all';

function formatSpeed(bps) {
  if (!bps || bps <= 0) return '—';
  return formatSize(bps) + '/s';
}

function formatEta(secs) {
  if (secs === null || secs === undefined || secs < 0) return '—';
  const m = Math.floor(secs / 60);
  const s = Math.floor(secs % 60);
  return `${m}:${String(s).padStart(2, '0')}`;
}

function refreshEmptyState() {
  jobsEmpty.style.display = jobs.size === 0 ? '' : 'none';
  jobsTable.style.display = jobs.size === 0 ? 'none' : '';
}

function applyFilter() {
  for (const job of jobs.values()) {
    job.row.style.display = currentFilter === 'all' || job.status === currentFilter ? '' : 'none';
  }
}

filterBtns.forEach((btn) => {
  btn.addEventListener('click', () => {
    filterBtns.forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    currentFilter = btn.dataset.filter;
    applyFilter();
  });
});

function createJobRow(jobKey, source, destination) {
  const row = document.createElement('tr');

  const jobCell = document.createElement('td');
  jobCell.textContent = `#${jobKey}`;

  const sourceCell = document.createElement('td');
  sourceCell.className = 'job-path';
  sourceCell.title = source;
  sourceCell.textContent = source;

  const destCell = document.createElement('td');
  destCell.className = 'job-path';
  destCell.title = destination;
  destCell.textContent = destination;

  const statusCell = document.createElement('td');
  const badge = document.createElement('span');
  badge.className = 'job-badge running';
  badge.textContent = 'Running';
  const errorMsg = document.createElement('div');
  errorMsg.className = 'job-error-msg';
  errorMsg.style.display = 'none';
  statusCell.append(badge, errorMsg);

  const progressCell = document.createElement('td');
  const progressWrap = document.createElement('div');
  progressWrap.className = 'job-progress-wrap';
  const progressBar = document.createElement('div');
  progressBar.className = 'job-progress-bar';
  progressWrap.appendChild(progressBar);
  progressCell.appendChild(progressWrap);

  const pctCell = document.createElement('td');
  const etaCell = document.createElement('td');
  const speedCell = document.createElement('td');

  const cancelCell = document.createElement('td');
  const cancelBtn = document.createElement('button');
  cancelBtn.type = 'button';
  cancelBtn.className = 'job-cancel';
  cancelBtn.textContent = '✕';
  cancelBtn.title = 'Cancel';
  cancelBtn.addEventListener('click', () => invoke('cancel_transfer', { jobKey }).catch(console.error));
  cancelCell.appendChild(cancelBtn);

  row.append(jobCell, sourceCell, destCell, statusCell, progressCell, pctCell, etaCell, speedCell, cancelCell);
  jobsBody.appendChild(row);

  const job = {
    status: 'running',
    source,
    destination,
    row,
    els: { badge, errorMsg, progressBar, pctCell, etaCell, speedCell, cancelBtn },
  };
  jobs.set(jobKey, job);
  refreshEmptyState();
  applyFilter();
  return job;
}

function setJobStatus(job, status, message) {
  job.status = status;
  const { badge, errorMsg, progressBar, cancelBtn } = job.els;
  badge.className = 'job-badge ' + status;
  badge.textContent = status === 'running' ? 'Running' : status === 'success' ? 'Success' : 'Failed';
  progressBar.classList.toggle('failed', status === 'failed');
  progressBar.classList.toggle('success', status === 'success');
  cancelBtn.style.display = status === 'running' ? '' : 'none';
  if (message) {
    errorMsg.textContent = message;
    errorMsg.title = message;
    errorMsg.style.display = '';
  }
  applyFilter();
}

listen('sync-event', ({ payload: ev }) => {
  const job = jobs.get(ev.job_key);
  if (!job) return; // event for a job whose row wasn't created (shouldn't happen)

  if (ev.event === 'progress') {
    const { progressBar, pctCell, etaCell, speedCell } = job.els;
    if (ev.bytes_total > 0) {
      const pct = Math.min(100, (ev.bytes_done / ev.bytes_total) * 100);
      progressBar.style.width = pct + '%';
      pctCell.textContent = pct.toFixed(0) + '%';
    }
    etaCell.textContent = formatEta(ev.eta_secs);
    speedCell.textContent = formatSpeed(ev.speed_bps);
  } else if (ev.event === 'completed') {
    setJobStatus(job, ev.success ? 'success' : 'failed', ev.cancelled ? 'cancelled' : undefined);
    job.els.progressBar.style.width = '100%';
    job.els.etaCell.textContent = '—';
    job.els.speedCell.textContent = '—';
  } else if (ev.event === 'error') {
    setJobStatus(job, 'failed', ev.message);
  }
});

startBtn.addEventListener('click', async () => {
  const local = document.getElementById('local').value.trim();
  const remote = document.getElementById('remote').value;
  const remotePath = document.getElementById('remotePath').value.trim();
  const dir = document.querySelector('input[name=dir]:checked').value;
  const encryptPassword = document.getElementById('encryptPassword').value;

  if (!local || !remote) { alert('fill in local path and pick a remote'); return; }
  if (!encryptPassword) { alert('enter the encryption password — every file is encrypted/decrypted with it'); return; }

  const remoteFs = `${remote}:${remotePath}`;
  const restore = dir === 'restore';
  const src = restore ? remoteFs : local;
  const dst = restore ? local : remoteFs;

  try {
    const jobKey = await invoke('start_transfer', { local, remoteFs, restore, encryptPassword });
    createJobRow(jobKey, src, dst);
  } catch (e) {
    alert('failed to start transfer: ' + e);
  }
});

// ---- Cloud Explorer ----

const browseSelect = document.getElementById('browseRemote');
const browseUpBtn = document.getElementById('browseUp');
const browseListEl = document.getElementById('browseList');
const breadcrumbEl = document.getElementById('breadcrumb');

let currentRemote = '';
let currentPath = '';

function formatSize(bytes) {
  if (bytes < 0) return '—';
  if (bytes < 1024) return bytes + ' B';
  const units = ['KB', 'MB', 'GB', 'TB'];
  let val = bytes, i = -1;
  do { val /= 1024; i++; } while (val >= 1024 && i < units.length - 1);
  return val.toFixed(1) + ' ' + units[i];
}

function browseRow(entry) {
  const row = document.createElement('div');
  row.className = 'browse-row' + (entry.is_dir ? ' dir' : '');

  const icon = document.createElement('span');
  icon.className = 'icon';
  icon.textContent = entry.is_dir ? '📁' : '📄';

  const name = document.createElement('span');
  name.className = 'name';
  name.textContent = entry.name;

  const size = document.createElement('span');
  size.className = 'size';
  size.textContent = formatSize(entry.size);

  row.append(icon, name, size);
  if (entry.is_dir) {
    row.addEventListener('click', () => browseTo(currentRemote, entry.path));
  }
  return row;
}

async function browseTo(remote, path) {
  currentRemote = remote;
  currentPath = path;
  breadcrumbEl.textContent = '/' + path;
  browseUpBtn.disabled = !path;
  browseListEl.innerHTML = '<div class="browse-status">loading…</div>';

  try {
    const entries = await invoke('browse_remote', { fsPath: `${remote}:${path}` });
    if (!entries || entries.length === 0) {
      browseListEl.innerHTML = '<div class="browse-empty">empty folder</div>';
      return;
    }
    entries.sort((a, b) => (b.is_dir - a.is_dir) || a.name.localeCompare(b.name));
    browseListEl.innerHTML = '';
    for (const entry of entries) browseListEl.appendChild(browseRow(entry));
  } catch (e) {
    browseListEl.innerHTML = '';
    const err = document.createElement('div');
    err.className = 'browse-status';
    err.textContent = 'failed to browse: ' + e;
    browseListEl.appendChild(err);
  }
}

browseSelect.addEventListener('change', () => {
  if (browseSelect.value) browseTo(browseSelect.value, '');
});

browseUpBtn.addEventListener('click', () => {
  const parts = currentPath.split('/').filter(Boolean);
  parts.pop();
  browseTo(currentRemote, parts.join('/'));
});
