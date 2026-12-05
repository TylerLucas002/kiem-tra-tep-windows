const sessions = new Map();
const megabyte = 1024 * 1024;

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
  root.querySelector('[data-select]').disabled = active || phase === 'scanning';
  root.querySelector('[data-cancel]').hidden = !active;
  root.querySelector('[data-retry]').hidden = phase !== 'paused';
  progress.hidden = !active && phase !== 'scanning';
  progress.max = size || 1;
  progress.value = offset;
  const amount = `${(offset / megabyte).toFixed(1)} / ${(size / megabyte).toFixed(1)} MB`;
  if (phase === 'sending') status.textContent = `Đang tải ${name} · ${amount}`;
  else if (phase === 'paused') status.textContent = `Chờ kết nối để tải tiếp ${name} · ${amount}`;
  else if (phase === 'scanning') status.textContent = `Đã tải đủ ${amount}. Đang quét ${name}…`;
  else if (phase === 'done') status.textContent = `Đã tải đủ ${(size / megabyte).toFixed(1)} MB · Xem kết quả bên dưới.`;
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
  sessions.set(key, state);
  Object.assign(state, { root, trigger: setTriggerValue, partSize: data.partSize });
  const input = root.querySelector('input');
  root.querySelector('[data-select]').onclick = () => input.click();
  root.querySelector('[data-retry]').onclick = () => { state.attempts = 0; send(state); };
  root.querySelector('[data-cancel]').onclick = () => {
    const { id } = state;
    state.id = null;
    state.trigger('cancel', id);
    finish(state, 'idle', 'Đã hủy tải tệp.');
  };
  input.onchange = () => {
    const [file] = input.files;
    input.value = '';
    if (!file) return;
    if (file.size === 0 || file.size > data.maxSize) {
      finish(state, 'error', `Hãy chọn tệp có nội dung và không vượt quá ${data.maxSize / megabyte} MB.`);
      return;
    }
    const id = crypto.randomUUID().replaceAll('-', '');
    Object.assign(state, { file, id, offset: 0, size: file.size, name: file.name, phase: 'sending' });
    draw(state);
    void sendNext(state);
  };

  const receipt = data.receipt;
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
      void sendNext(state);
    }
  }
  draw(state);
}
