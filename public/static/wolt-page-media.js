(() => {
  const panel = document.getElementById('wolt-media');
  const root = document.getElementById('wolt-page');
  if (!panel || !root) return;

  const name = root.dataset.woltName;
  const config = JSON.parse(document.getElementById('wolt-config').textContent);
  const display = config.display_name || name;
  const recipient = panel.querySelector('[data-media-recipient]');
  const form = panel.querySelector('[data-media-form]');
  const note = panel.querySelector('[data-media-note]');
  const preview = panel.querySelector('[data-media-preview]');
  const disclosure = panel.querySelector('[data-media-disclosure]');
  const feedback = panel.querySelector('[data-media-feedback]');
  const submit = panel.querySelector('[data-media-submit]');
  const remove = panel.querySelector('[data-media-remove]');
  const check = panel.querySelector('[data-media-status]');
  const retry = panel.querySelector('[data-media-retry]');
  const pickers = [...panel.querySelectorAll('[data-media-kind]')];
  const storageKey = `wolt-media:${name}`;
  const newID = () => Array.from(crypto.getRandomValues(new Uint8Array(16)),
    byte => byte.toString(16).padStart(2, '0')).join('');
  let pending = null;
  let selection = null;
  let objectURL = null;
  let sending = false;
  let state = '';

  recipient.textContent = display === name ? `Send to ${name}` : `Send to ${display} (${name})`;
  submit.textContent = `Submit to ${display}`;

  function remember(id) {
    try {
      if (id) sessionStorage.setItem(storageKey, id);
      else sessionStorage.removeItem(storageKey);
    } catch { /* The current page still retains the ID. */ }
  }

  try {
    const id = sessionStorage.getItem(storageKey);
    if (/^[0-9a-f]{32}$/.test(id || '')) {
      pending = { id };
      state = 'unknown';
      panel.open = true;
      feedback.textContent = 'Check the status of your last attachment.';
    }
  } catch { /* Storage can be unavailable in private browsing. */ }

  function refresh() {
    const frozen = sending || !!pending;
    pickers.forEach(picker => { picker.disabled = frozen; });
    note.disabled = frozen;
    submit.disabled = sending || !selection || (pending && state !== 'missing');
    remove.hidden = !selection || frozen;
    check.hidden = !pending || ['failed_retryable', 'uncertain_retryable', 'missing'].includes(state);
    retry.hidden = !['failed_retryable', 'uncertain_retryable'].includes(state);
    check.disabled = sending;
    retry.disabled = sending;
  }

  function clearPreview() {
    if (objectURL) URL.revokeObjectURL(objectURL);
    objectURL = null;
    preview.replaceChildren();
  }

  function resetDraft() {
    selection = null;
    pickers.forEach(picker => { picker.value = ''; });
    note.value = '';
    disclosure.hidden = true;
    clearPreview();
  }

  function select(file, kind) {
    clearPreview();
    selection = { file, kind };
    feedback.textContent = '';
    const summary = document.createElement('p');
    summary.textContent = `${file.name} · ${Math.ceil(file.size / 1000)} KB`;
    const media = document.createElement({ photo: 'img', voice: 'audio', video: 'video' }[kind]);
    if (kind === 'photo') media.alt = 'Selected photo preview';
    else media.controls = true;
    if (kind === 'video') media.playsInline = true;
    media.addEventListener('error', () => media.remove(), { once: true });
    objectURL = URL.createObjectURL(file);
    media.src = objectURL;
    preview.append(summary, media);
    disclosure.textContent = kind === 'video'
      ? `${display} receives a private copy of the video with its container and stream metadata removed, and your note. The upload expires after 30 days unless moved into work.`
      : kind === 'photo'
      ? `${display} receives a private photo with its metadata removed and your note. The upload expires after 30 days unless moved into work.`
      : `The configured transcription service receives the recording. ${display} receives the transcript and your note. Audio is deleted after transcription succeeds, or within 24 hours if it fails.`;
    disclosure.hidden = false;
    refresh();
  }

  for (const picker of pickers) {
    picker.addEventListener('change', () => {
      const file = picker.files[0];
      if (!file) return;
      const kind = picker.dataset.mediaKind;
      const limit = kind === 'photo' ? 15 : 20;
      if (!file.size || file.size > limit * 1_000_000) {
        picker.value = '';
        feedback.textContent = `Choose a file between 1 byte and ${limit} MB.`;
        return;
      }
      pickers.filter(other => other !== picker).forEach(other => { other.value = ''; });
      select(file, kind);
    });
  }

  remove.addEventListener('click', () => {
    resetDraft();
    feedback.textContent = 'Attachment removed.';
    refresh();
  });

  function finish(message, clear = false) {
    feedback.textContent = message;
    pending = null;
    remember(null);
    if (clear) resetDraft();
  }

  function acceptState(next) {
    state = next;
    switch (state) {
      case 'delivered': finish(`Queued for ${display}.`, true); break;
      case 'received':
      case 'stored':
      case 'ready': feedback.textContent = 'Processing attachment…'; break;
      case 'busy': feedback.textContent = 'Submission is busy. Check status before sending again.'; break;
      case 'transcribing': feedback.textContent = 'Transcribing…'; break;
      case 'failed_retryable': feedback.textContent = 'Transcription failed. You can retry this recording.'; break;
      case 'uncertain_retryable': feedback.textContent = 'The transcription outcome is uncertain. You can retry this recording.'; break;
      case 'expired': finish('Recording expired. Choose a recording to send again.', true); break;
      case 'rejected': finish('The attachment did not pass the format, size, or duration checks. Choose another file.'); break;
      case 'interrupted': finish('Processing was interrupted. Submit the attachment again.'); break;
      case 'undeliverable': finish('The attachment could not be queued.'); break;
      case 'missing':
        if (pending.file) feedback.textContent = 'No receipt found. Submit the same attachment again to retry.';
        else finish('No receipt found. Choose an attachment to send.');
        break;
      default:
        state = 'unknown';
        feedback.textContent = 'The result is unclear. Check status before sending again.';
    }
  }

  async function request(action) {
    if (sending || !pending) return;
    sending = true;
    refresh();
    try {
      const options = { method: 'POST', mode: 'same-origin', redirect: 'error',
        signal: AbortSignal.timeout(120_000) };
      if (action === pending.kind) {
        options.body = pending.file;
        // HTTP headers are bytes. Encode arbitrary note text as ASCII JSON.
        const encodedNote = JSON.stringify(pending.note).replace(/[\u007f-\uffff]/g,
          char => '\\u' + char.charCodeAt(0).toString(16).padStart(4, '0'));
        options.headers = { 'Content-Type': 'application/octet-stream', 'X-Wolt-Note': encodedNote };
      }
      const response = await fetch(`/wolts/${encodeURIComponent(name)}/media/${pending.id}/${action}`, options);
      if (response.status === 403) finish('Attachments are unavailable here.');
      else if (response.status === 404) finish('Recipient unavailable.');
      else if ([429, 507].includes(response.status)) {
        // Nothing was received: the same attachment and ID can be submitted again.
        state = 'missing';
        feedback.textContent = response.status === 429
          ? 'Too many attachments this minute. Wait a minute, then submit again.'
          : 'Lodge attachment storage is full. Nothing was queued.';
      }
      else if ([400, 413].includes(response.status)) acceptState('rejected');
      else acceptState((await response.json()).state);
    } catch {
      acceptState('unknown');
    } finally {
      sending = false;
      refresh();
    }
  }

  form.addEventListener('submit', event => {
    event.preventDefault();
    if (sending || !selection || (pending && state !== 'missing')) return;
    if (!pending) {
      pending = { ...selection, note: note.value, id: newID() };
      remember(pending.id);
    }
    feedback.textContent = 'Uploading attachment…';
    request(pending.kind);
  });
  check.addEventListener('click', () => request('status'));
  retry.addEventListener('click', () => request('retry'));
  refresh();
})();
