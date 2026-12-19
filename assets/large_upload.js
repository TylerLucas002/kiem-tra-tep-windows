const sessions = new Map();
const megabyte = 1024 * 1024;

function formatSize(bytes) {
  if (bytes < 1024) return `${bytes} byte`;
  if (bytes < megabyte) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / megabyte).toFixed(1)} MB`;
}

function base64(blob) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result.split(',', 2)[1]);
    reader.onerror = () => reject(reader.error);
    reader.readAsDataURL(blob);
  });
}

async function encode(blob) {
  if (typeof CompressionStream === 'function') {
    const stream = blob.stream().pipeThrough(new CompressionStream('deflate'));
    const packed = await new Response(stream).blob();
    if (packed.size < blob.size) return { encoding: 'deflate', data: await base64(packed) };
  }
  return { encoding: 'raw', data: await base64(blob) };
}

function draw(state) {
  const { root, phase, size, offset, name } = state;
  const progress = root.querySelector('progress');
  const status = root.querySelector('[role="status"]');
  const active = phase === 'sending' || phase === 'paused';
  const select = root.querySelector('[data-select]');
  select.disabled = active || phase === 'scanning';
  select.textContent = phase === 'done' ? 'Đổi tệp' : 'Chọn tệp';
  root.querySelector('[data-cancel]').hidden = !active;
  root.querySelector('[data-clear]').hidden = phase !== 'done';
  root.querySelector('[data-retry]').hidden = phase !== 'paused';
  progress.hidden = !active && phase !== 'scanning';
  progress.max = size || 1;
  progress.value = offset;
  const amount = `${formatSize(offset)} / ${formatSize(size)}`;
  if (phase === 'sending') status.textContent = `Đang tải ${name} · ${amount}`;
  else if (phase === 'paused') status.textContent = `Chờ kết nối để tải tiếp ${name} · ${amount}`;
  else if (phase === 'scanning') status.textContent = `Đã tải đủ ${amount}. Đang quét ${name}…`;
  else if (phase === 'done') status.textContent = `Đã tải ${name} · ${formatSize(size)}`;
  else status.textContent = state.message || '';
}

function finish(state, phase, message = '') {
  clearTimeout(state.timer);
  state.file = null;
  state.packet = null;
  state.phase = phase;
  state.message = message;
  draw(state);
}

function send(state) {
  if (!state.packet || !state.root.isConnected) return;
  clearTimeout(state.timer);
  state.phase = 'sending';
  state.attempts += 1;
  state.trigger('part', { ...state.packet, attempt: state.attempts });
  state.timer = setTimeout(() => {
    if (!state.root.isConnected) return;
    if (state.attempts < 3) send(state);
    else {
      state.phase = 'paused';
      draw(state);
    }
  }, 120_000);
  draw(state);
}

async function sendNext(state) {
  const { file, id, offset, size } = state;
  if (!file || offset >= size) return;
  try {
    const payload = await encode(file.slice(offset, Math.min(size, offset + state.partSize)));
    if (file !== state.file || offset !== state.offset) return;
    state.packet = { id, size, offset, name: file.name, ...payload };
    state.attempts = 0;
    send(state);
  } catch {
    if (file !== state.file) return;
    state.trigger('cancel', id);
    finish(state, 'error', 'Trình duyệt chưa đọc được tệp. Hãy chọn lại tệp.');
  }
}

export default function ({ key, parentElement, data, setTriggerValue }) {
  const root = parentElement.querySelector('[data-large-upload]');
  if (!root) return;
  const state = sessions.get(key) || { phase: 'idle', offset: 0, size: 0 };
  const reconnected = state.root && state.root !== root && !state.root.isConnected;
  sessions.set(key, state);
  Object.assign(state, { root, trigger: setTriggerValue, partSize: data.partSize });
  const input = root.querySelector('input');
  root.querySelector('[data-select]').onclick = () => input.click();
  root.querySelector('[data-retry]').onclick = () => { state.attempts = 0; send(state); };
  function stopUpload(message) {
    const { id } = state;
    state.id = null;
    state.trigger('cancel', id);
    finish(state, 'idle', message);
  }
  root.querySelector('[data-cancel]').onclick = () => stopUpload('Đã hủy tải tệp.');
  root.querySelector('[data-clear]').onclick = () => stopUpload('');
  function choose(file) {
    if (!file || root.querySelector('[data-select]').disabled) return;
    if (file.size === 0 || file.size > data.maxSize) {
      finish(state, 'error', `Hãy chọn tệp có nội dung và không vượt quá ${data.maxSize / megabyte} MB.`);
      return;
    }
    const id = Array.from(crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, '0')).join('');
    Object.assign(state, { file, id, offset: 0, size: file.size, name: file.name, phase: 'sending' });
    draw(state);
    void sendNext(state);
  }
  input.onchange = () => {
    const [file] = input.files;
    input.value = '';
    choose(file);
  };
  root.ondragover = event => {
    if (!event.dataTransfer.types.includes('Files')) return;
    event.preventDefault();
    const busy = root.querySelector('[data-select]').disabled;
    event.dataTransfer.dropEffect = busy ? 'none' : 'copy';
    root.toggleAttribute('data-dragging', !busy);
  };
  root.ondragleave = event => {
    if (!root.contains(event.relatedTarget)) root.removeAttribute('data-dragging');
  };
  root.ondrop = event => {
    if (!event.dataTransfer.types.includes('Files')) return;
    event.preventDefault();
    root.removeAttribute('data-dragging');
    const files = event.dataTransfer.files;
    if (root.querySelector('[data-select]').disabled) return;
    if (files.length === 1) choose(files[0]);
    else finish(state, 'error', 'Chỉ chọn một tệp mỗi lượt quét.');
  };

  const receipt = data.receipt;
  let acknowledged = false;
  if (receipt?.id && receipt.id === state.id) {
    if (receipt.phase === 'error') finish(state, 'error', receipt.message);
    else if (receipt.phase === 'scanning' || receipt.phase === 'done') {
      state.offset = receipt.received;
      finish(state, receipt.phase);
    } else if (receipt.phase === 'receiving' && state.file && receipt.received > state.offset) {
      clearTimeout(state.timer);
      state.packet = null;
      state.offset = receipt.received;
      state.phase = 'sending';
      acknowledged = true;
      void sendNext(state);
    }
  }
  if (reconnected && !acknowledged && state.phase === 'sending' && state.packet) send(state);
  draw(state);
}
