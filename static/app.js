const $ = id => document.getElementById(id);
let state;
let busy = false;

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function renderLogs() {
  if (!state) return;
  const filter = $('log-filter').value;
  const events = state.events.filter(event => {
    if (filter === 'all') return true;
    if (filter === 'handshake') return /ISSUE|R_A|R_B|Ticket|KDC reply|Secure channel|Requesting K_AB/.test(event.text);
    if (filter === 'rpc') return /RPC|HMAC|ACCEPT|ATTACK|REJECT|RESPONSE/.test(event.text);
    return /REJECT|ATTACK/.test(event.text);
  });
  const previousScroll = $('trace').scrollTop;
  $('trace').replaceChildren(...events.map(event => {
    const row = element('li');
    row.append(element('span', 'stamp', `${event.time.toFixed(3)}s`),
      element('span', 'source', `[${event.source}] `),
      element('span', /REJECT|ATTACK|REPLAY|INTEGRITY/.test(event.text) ? 'warning' : '', event.text));
    return row;
  }));
  $('trace').scrollTop = $('auto-scroll').checked ? $('trace').scrollHeight : previousScroll;
}

function render(next) {
  state = next;
  const client = state.nodes.find(node => node.role === 'CLIENT');
  const kdc = state.nodes.find(node => node.role === 'KDC');
  const server = state.nodes.find(node => node.role === 'SERVER');
  const connected = client.connected && client.online && server.online;
  const titles = {CLIENT: 'Client · Alice', KDC: 'KDC', SERVER: 'Server · Bob'};
  const descriptions = {CLIENT: 'Xin vé / gửi RPC', KDC: `Đã cấp ${kdc.issued ?? 0} vé`, SERVER: 'Lưu Balance'};
  $('actors').replaceChildren(...state.nodes.map(node => {
    const card = element('div', 'actor');
    card.append(element('b', '', titles[node.role]), element('span', '', node.online ? descriptions[node.role] : 'Đã dừng'),
      element('small', '', `PID ${node.pid} · :${node.address.split(':').at(-1)}`));
    card.title = node.address;
    return card;
  }));
  $('session-status').textContent = connected ? 'Đã xác thực Alice ↔ Bob' : 'Chưa xác thực';
  $('session-status').className = `session-status${connected ? ' connected' : ''}`;
  $('connect').textContent = connected ? 'Tạo phiên mới' : 'Bắt tay KDC';
  $('session-detail').textContent = connected ? `Session ${client.session_id.slice(0, 12)}… · Còn ${client.expires_in} giây` : 'Cần bắt tay trước khi gửi RPC.';
  $('channel-status').textContent = connected ? 'Kênh AES + HMAC đã sẵn sàng' : 'Chưa có kênh xác thực';
  $('balance').textContent = server.balance ?? '—';
  $('executed').textContent = server.executed ?? 0;
  $('replays').textContent = server.rejected_replay ?? 0;
  $('integrity').textContent = server.rejected_integrity ?? 0;
  ['write', 'read'].forEach(id => { $(id).disabled = busy || !connected; });
  ['replay', 'tamper'].forEach(id => { $(id).disabled = busy || !connected || !client.can_replay; });
  $('connect').disabled = busy || !state.nodes.every(node => node.online);
  $('reset').disabled = busy;
  const result = client.last_result;
  let title = connected ? 'Kênh xác thực đã thiết lập' : 'Sẵn sàng';
  let detail = connected ? 'Gửi Write hoặc Read để thử RPC được mã hóa.' : 'Bắt tay KDC, rồi gửi Write(Balance, 500).';
  let kind = connected ? 'success' : 'neutral';
  if (result) {
    title = result.ok ? `ĐÃ NHẬN · Balance = ${result.balance}` : `ĐÃ CHẶN · ${result.code}`;
    detail = result.ok ? `Server đã thực thi ${result.executed} RPC. Phản hồi AES/HMAC được client xác minh.` : result.message;
    kind = result.ok ? 'success' : result.code === 'INTEGRITY' ? 'integrity' : 'blocked';
  }
  $('result').className = `result ${kind}`;
  $('result').replaceChildren(element('strong', '', title), element('span', '', detail));
  $('plaintext').textContent = client.last_plaintext ? JSON.stringify(client.last_plaintext, null, 2) : 'Chưa có RPC.';
  $('wire').textContent = client.last_wire ? JSON.stringify(client.last_wire, null, 2) : 'Chưa có gói tin.';
  $('packet-note').textContent = result?.scenario === 'TAMPER' ? 'Ciphertext đã bị sửa 1 bit; IV, nonce và HMAC gốc được giữ nguyên.' : result?.scenario === 'REPLAY' ? 'Gói cũ được gửi lại nguyên vẹn: cùng nonce, IV, ciphertext và HMAC.' : 'IV và nonce được tạo mới cho mỗi RPC hợp lệ.';
  renderLogs();
}

async function action(payload) {
  if (busy) return;
  busy = true;
  if (state) render(state);
  $('notice').className = '';
  $('notice').textContent = 'Đang thực hiện…';
  try {
    const response = await fetch('/api/action', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload)});
    const data = await response.json();
    if (data.state) render(data.state);
    if (!response.ok) throw new Error(data.message);
    if (payload.action === 'reset') $('value').value = 500;
    $('notice').textContent = data.message;
  } catch (error) {
    $('notice').textContent = error.message;
    $('notice').className = 'error';
  } finally {
    busy = false;
    if (state) render(state);
  }
}

$('connect').addEventListener('click', () => action({action: 'connect'}));
$('rpc-form').addEventListener('submit', event => { event.preventDefault(); action({action: 'call', operation: 'write', value: Number($('value').value)}); });
$('read').addEventListener('click', () => action({action: 'call', operation: 'read'}));
$('replay').addEventListener('click', () => action({action: 'replay'}));
$('tamper').addEventListener('click', () => action({action: 'tamper'}));
$('reset').addEventListener('click', () => action({action: 'reset'}));
$('log-filter').addEventListener('change', renderLogs);
document.querySelectorAll('.tab').forEach(tab => tab.addEventListener('click', () => {
  document.querySelectorAll('.tab').forEach(button => {
    const active = button === tab;
    button.classList.toggle('active', active);
    button.setAttribute('aria-selected', String(active));
    $(`${button.dataset.tab}-panel`).hidden = !active;
  });
  renderLogs();
}));

async function refresh() {
  if (busy) return;
  try {
    const response = await fetch('/api/state');
    if (!response.ok) throw new Error('Không đọc được trạng thái server.');
    const next = await response.json();
    if (!busy) render(next);
    if ($('notice').textContent.startsWith('Đang kết nối')) $('notice').textContent = 'Sẵn sàng. Bắt đầu bằng nút Bắt tay KDC.';
  } catch (error) {
    $('notice').textContent = `${error.message} Kiểm tra python server.py đang chạy.`;
    $('notice').className = 'error';
  }
}
refresh();
setInterval(refresh, 1500);
