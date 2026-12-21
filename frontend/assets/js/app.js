const byId = (id) => document.getElementById(id);
const isRecord = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const isCount = (value) => Number.isSafeInteger(value) && value >= 0;
const isTaskId = (value) => (typeof value === 'string' || Number.isSafeInteger(value)) && /^[1-9]\d*$/.test(String(value));
const isProgress = (value) => typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= 100;
const display = (value, fallback = '未提供') => value === null || value === undefined || value === '' ? fallback : String(value);
const taskStatuses = new Map([
  ['pending', ['待处理', 'warning']], ['running', ['进行中', 'info']],
  ['completed', ['已完成', 'success']], ['failed', ['失败', 'error']],
]);
const severities = new Map([
  ['critical', ['严重', 'error']], ['high', ['高危', 'error']], ['medium', ['中危', 'warning']],
  ['low', ['低危', 'info']], ['info', ['提示', 'neutral']], ['informational', ['提示', 'neutral']],
]);
const decisions = new Map([
  ['high_risk', ['高风险', 'error']], ['review', ['待复核', 'warning']], ['suppressed', ['疑似误报', 'neutral']],
]);
const manualStatuses = new Map([
  ['unreviewed', ['人工·待复核', 'warning']], ['confirmed', ['人工·确认漏洞', 'error']],
  ['false_positive', ['人工·标记误报', 'neutral']],
]);
const verdicts = new Map([
  ['vulnerable', ['倾向存在风险', 'error']], ['safe', ['倾向无风险', 'neutral']],
  ['uncertain', ['无法确定', 'warning']], ['not_reviewed', ['未复核', 'neutral']], ['error', ['复核失败', 'error']],
]);
const modes = new Map([['rule', '仅规则分析'], ['hybrid', '规则 + 模型辅助复核']]);
const dateFormatter = new Intl.DateTimeFormat('zh-CN', {
  year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false,
});

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function feedback(id, state, message) {
  const node = byId(id);
  node.dataset.state = state;
  // Avoid announcing an unchanged polling message every 1.5 seconds.
  if (node.textContent !== message) node.textContent = message;
}

function formatDate(value) {
  if (!value) return '—';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? display(value) : dateFormatter.format(date);
}

function applyBadge(node, value, lookup) {
  const [label, tone] = lookup.get(String(value).toLowerCase()) ?? [display(value, '未知'), 'neutral'];
  node.className = 'status-badge';
  node.dataset.tone = tone;
  node.textContent = label;
  return node;
}

const manualStatusOf = (finding) => manualStatuses.has(String(finding.manual_status))
  ? String(finding.manual_status) : 'unreviewed';

function updateManualSummary(findings) {
  const counts = { unreviewed: 0, confirmed: 0, false_positive: 0 };
  findings.forEach((finding) => { counts[manualStatusOf(finding)] += 1; });
  const reviewed = counts.confirmed + counts.false_positive;
  byId('manual-progress').textContent =
    `人工复核：已复核 ${reviewed} / ${findings.length} · 确认漏洞 ${counts.confirmed} · 标记误报 ${counts.false_positive} · 待复核 ${counts.unreviewed}`;
}

function metadata(label, value) {
  const group = element('div');
  group.append(element('dt', '', label), element('dd', '', display(value)));
  return group;
}

class ApiError extends Error {
  constructor(message, status = null, uncertain = false) {
    super(message);
    this.status = status;
    this.uncertain = uncertain;
  }
}

async function requestJson(url, { method = 'GET', body, headers = {}, timeoutMs = 15000 } = {}) {
  const controller = new AbortController();
  const timeout = window.setTimeout(() => controller.abort(), timeoutMs);
  const isPost = method === 'POST';
  try {
    const response = await fetch(url, {
      method, body, headers: { Accept: 'application/json', 'X-Audit-Request': '1', ...headers },
      mode: 'same-origin', cache: 'no-store', credentials: 'same-origin', signal: controller.signal,
    });
    const data = await response.json().catch(() => null);
    if (!response.ok) {
      const messages = new Map([
        [400, '请求或文件内容无效，请检查文件格式、编码及 ZIP 内容。'],
        [403, '请求被安全校验拒绝，请从本服务的工作台提交。'],
        [404, '任务不存在或接口未找到。'],
        [409, '任务当前状态不允许此操作，请刷新后查看。'],
        [413, '文件超限，请检查上传大小、单源码大小及 ZIP 源码数量和总量。'],
        [415, '格式不支持，仅接受 UTF-8 的 PHP、Python 源文件或 ZIP。'],
        [422, '请求参数或文件校验失败，请检查名称、模式、编码及上传限额。'],
        [429, '当前并发任务已达上限，请等待已有任务结束后再提交。'],
        [503, '服务不可用，请检查数据库是否配置及可连接；健康状态不验证连通性。'],
      ]);
      const base = messages.get(response.status) ?? '请求失败，请检查后端服务后重试。';
      const detail = typeof data?.detail === 'string' ? data.detail : Array.isArray(data?.detail)
        ? data.detail.filter(isRecord).map((item) => display(item.msg, '参数无效')).join('；') : '';
      throw new ApiError(`HTTP ${response.status} · ${base}${detail ? ` 服务说明：${detail}` : ''}`, response.status,
        isPost && response.status >= 500 && response.status !== 503);
    }
    if (response.status === 204) return null;
    // 202 is a successful response too; do not require status 200.
    if (!isRecord(data)) throw new ApiError('接口返回的数据格式不正确，请检查后端服务。', response.status, isPost);
    return data;
  } catch (error) {
    if (controller.signal.aborted) throw new ApiError('请求超时，请确认后端服务可用后重试。', null, isPost);
    if (error instanceof TypeError) throw new ApiError('无法连接后端服务，请检查服务是否启动及网络连接。', null, isPost);
    throw error;
  } finally {
    window.clearTimeout(timeout);
  }
}

function errorText(error) {
  return error instanceof Error ? error.message : '请求失败，请稍后重试。';
}

function setupHealth(onChange) {
  let loading = false;
  async function load() {
    if (loading) return;
    loading = true;
    onChange(null, 'loading');
    try {
      const data = await requestJson('/api/health');
      if (typeof data.status !== 'string' || typeof data.phase !== 'string' ||
          typeof data.database_configured !== 'boolean' || typeof data.llm_configured !== 'boolean' ||
          typeof data.audit_available !== 'boolean') {
        throw new Error('配置响应不完整，无法确认是否可创建任务。');
      }
      onChange(data, 'success');
    } catch (error) {
      onChange(null, 'error', errorText(error));
    } finally {
      loading = false;
    }
  }
  byId('config-retry').addEventListener('click', load);
  void load();
}

function validateTask(task, expectedId) {
  if (!isRecord(task) || !isTaskId(task.id) || String(task.id) !== String(expectedId) ||
      !taskStatuses.has(task.status) || !isProgress(task.progress) || !modes.has(task.mode) || !isCount(task.file_count)) {
    throw new Error('任务接口返回的数据不完整或编号不匹配，请重试查询；不要重复上传。');
  }
}

function taskMetadata(task) {
  const fields = [
    ['任务编号', task.id], ['源文件', task.filename], ['分析模式', modes.get(task.mode) ?? display(task.mode)],
    ['源码文件数', task.file_count], ['创建时间', formatDate(task.created_at)], ['完成时间', formatDate(task.completed_at)],
  ];
  if (task.error_message) fields.push(['错误信息', task.error_message]);
  return fields.map(([label, value]) => metadata(label, value));
}

function renderWarning(id, message) {
  const node = byId(id);
  node.hidden = !message;
  node.textContent = message ? `任务警告：${display(message)}` : '';
}

function fileProblem(file) {
  if (!file) return '请选择一个 PHP、Python 源文件或 ZIP。';
  if (!/\.(php|py|zip)$/i.test(file.name)) return '格式不支持：仅接受 .php、.py 或 .zip 文件。';
  if (file.size === 0) return '文件为空，请选择包含源码的文件。';
  if (file.size > 5 * 1024 * 1024) return '上传超限：上传文件不得超过 5 MiB。';
  if (!/\.zip$/i.test(file.name) && file.size > 256 * 1024) return '单源码超限：每个源码文件不得超过 256 KiB。';
  return '';
}

function setupHome() {
  const form = byId('audit-form');
  const fileInput = byId('source-file');
  const mode = byId('audit-mode');
  const consent = byId('hybrid-consent');
  const submit = byId('audit-submit');
  const retry = byId('task-retry');
  let health = null;
  let healthState = 'loading';
  let healthError = '';
  let submitting = false;
  let uncertainSubmission = false;
  let invalidTask = false;
  let taskId = null;
  let timer = null;
  let polling = false;
  let queryBusy = false;
  let deadline = 0;
  const waitLimit = 15 * 60 * 1000;

  function syncForm() {
    const ready = health?.status === 'ok' && health.audit_available && health.database_configured;
    const locked = submitting || uncertainSubmission || Boolean(taskId) || invalidTask || !ready;
    const hybrid = mode.value === 'hybrid';
    byId('upload-fields').disabled = locked;
    byId('hybrid-consent-panel').hidden = !hybrid;
    consent.disabled = locked || !hybrid;
    consent.required = hybrid;
    submit.disabled = locked || Boolean(fileProblem(fileInput.files[0])) || (hybrid && (!health?.llm_configured || !consent.checked));
    submit.textContent = submitting ? '正在提交，请勿重复操作…' : taskId ? '当前任务已创建' : '开始审计';
    form.setAttribute('aria-busy', String(submitting));
    const configRetry = byId('config-retry');
    configRetry.disabled = healthState === 'loading' || submitting;
    configRetry.hidden = healthState === 'success' && ready && health.llm_configured;
    configRetry.textContent = healthState === 'loading' ? '读取中…' : '重新读取配置';
    let state = 'info';
    let message;
    if (submitting) { state = 'loading'; message = '正在校验或提交，请保持页面打开。'; }
    else if (uncertainSubmission) { state = 'warning'; message = '提交结果未知，已暂停上传。请先核对历史记录，避免重复创建。'; }
    else if (!health) { state = healthState; message = healthState === 'loading' ? '正在读取配置，暂不能提交。' : `${healthError} 无法确认配置，已禁用上传；请重试读取配置。`; }
    else if (taskId) message = `正在查看任务 #${taskId}；上传已锁定，可点击“新建另一任务”。`;
    else if (invalidTask) message = '任务链接无效，请从历史记录找回任务。';
    else if (health.status !== 'ok' || !health.audit_available) { state = 'error'; message = '审计服务未就绪，暂不能提交；请检查服务后重新读取配置。'; }
    else if (!health.database_configured) { state = 'error'; message = '数据库未配置，暂不能提交；请完善 config.env 并重启服务后重新读取。'; }
    else if (hybrid && !consent.checked) message = '模型复核需先主动勾选外发同意。';
    else message = '可创建任务。配置检查不验证数据库或模型连通性。';
    feedback('upload-availability', state, message);
  }

  function rememberTask(id, updateUrl = true) {
    taskId = String(id);
    byId('task-panel').hidden = false;
    byId('task-identity').textContent = `任务 #${taskId}`;
    const link = `/?task_id=${encodeURIComponent(taskId)}`;
    byId('task-permalink').href = link;
    byId('task-permalink').hidden = false;
    byId('task-report').href = `/report?task_id=${encodeURIComponent(taskId)}`;
    if (updateUrl) window.history.replaceState(null, '', link);
    syncForm();
  }

  function renderProgress(task) {
    byId('task-identity').textContent = `任务 #${taskId} · ${display(task.name, '未命名任务')}`;
    applyBadge(byId('task-state'), task.status, taskStatuses);
    byId('task-progress').value = task.progress;
    byId('task-progress-text').textContent = `${task.progress}%`;
    byId('task-meta').replaceChildren(...taskMetadata(task));
    renderWarning('task-warning', task.warning_message);
    byId('task-report').hidden = task.status !== 'completed';
  }

  function pausePolling(state, message, label = '重试查询此任务') {
    polling = false;
    window.clearTimeout(timer);
    retry.hidden = false;
    retry.disabled = queryBusy;
    retry.textContent = label;
    feedback('task-status', state, message);
  }

  function waitExpired() {
    pausePolling('warning', `任务 #${taskId} 已自动等待 15 分钟，已暂停查询，不代表任务失败。可继续查询同一任务或查看历史记录，请勿重复上传。`, '继续查询（再等待最多 15 分钟）');
  }

  async function queryTask() {
    if (!polling || queryBusy) return;
    if (Date.now() >= deadline) { waitExpired(); return; }
    queryBusy = true;
    retry.disabled = true;
    byId('task-meta').setAttribute('aria-busy', 'true');
    try {
      const data = await requestJson(`/api/tasks/${encodeURIComponent(taskId)}`, { timeoutMs: Math.min(15000, deadline - Date.now()) });
      validateTask(data, taskId);
      renderProgress(data);
      if (data.status === 'completed') {
        pausePolling('success', `任务 #${taskId} 已完成。请点击“查看审计报告”核对候选发现与任务警告。`);
        retry.hidden = true;
      } else if (data.status === 'failed') {
        pausePolling('error', `任务 #${taskId} 失败：${display(data.error_message, '后端未提供失败原因，请检查后端日志。')} 可在历史记录中保留并查看此任务。`);
        retry.hidden = true;
      } else {
        feedback('task-status', 'loading', `任务 #${taskId} · ${taskStatuses.get(data.status)[0]} · ${data.progress}%。正在自动查询，请勿重复上传。`);
      }
    } catch (error) {
      if (Date.now() >= deadline) waitExpired();
      else pausePolling('error', `${errorText(error)} 任务 #${taskId} 已保留；查询失败不代表任务失败，上方状态为最近一次结果。请重试查询或查看历史记录，不要重复上传。`);
    } finally {
      queryBusy = false;
      byId('task-meta').setAttribute('aria-busy', 'false');
      retry.disabled = polling;
      if (polling) {
        const remaining = deadline - Date.now();
        if (remaining <= 0) waitExpired();
        else timer = window.setTimeout(queryTask, Math.min(1500, remaining));
      }
    }
  }

  function startPolling() {
    if (!taskId || queryBusy || polling) return;
    window.clearTimeout(timer);
    deadline = Date.now() + waitLimit;
    polling = true;
    retry.hidden = false;
    retry.disabled = true;
    retry.textContent = '自动查询中…';
    feedback('task-status', 'loading', `正在查询任务 #${taskId}，不会重复提交文件…`);
    void queryTask();
  }

  retry.addEventListener('click', startPolling);
  fileInput.addEventListener('change', () => {
    const file = fileInput.files[0];
    const problem = fileProblem(file);
    fileInput.setCustomValidity(file ? problem : '');
    byId('file-status').textContent = !file ? '尚未选择文件。' : problem ||
      `已选择 ${file.name}（${(file.size / 1024).toFixed(1)} KiB）。${/\.zip$/i.test(file.name) ? 'ZIP 内部文件数量、大小、格式和 UTF-8 编码由服务端校验。' : '提交前将辅助检查 UTF-8 编码。'}`;
    byId('file-status').className = problem && file ? 'task-error' : 'small-note';
    syncForm();
  });
  mode.addEventListener('change', () => { consent.checked = false; syncForm(); });
  consent.addEventListener('change', syncForm);

  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    if (submitting || uncertainSubmission || taskId || invalidTask) return;
    if (health?.status !== 'ok' || !health.audit_available || !health.database_configured) { syncForm(); return; }
    if (mode.value !== 'rule' && mode.value !== 'hybrid') return;
    if (mode.value === 'hybrid' && (!health.llm_configured || !consent.checked)) {
      feedback('upload-status', 'error', '模型辅助复核必须已配置 LLM，且主动勾选同意发送候选上下文。');
      return;
    }
    const file = fileInput.files[0];
    const name = byId('task-name').value.trim();
    const problem = fileProblem(file);
    if (problem || Array.from(name).length > 100) {
      feedback('upload-status', 'error', problem || '任务名称不能超过 100 字。');
      return;
    }
    const selectedMode = mode.value;
    submitting = true;
    syncForm();
    feedback('upload-status', 'loading', '正在检查文件；不会执行上传代码…');
    let requestStarted = false;
    try {
      if (!/\.zip$/i.test(file.name)) {
        const buffer = await file.arrayBuffer();
        try { new TextDecoder('utf-8', { fatal: true }).decode(buffer); }
        catch { throw new Error('编码不支持：源码必须是有效的 UTF-8，请转换编码后重新选择文件。'); }
      }
      const body = new FormData();
      body.append('file', file);
      body.append('name', name);
      body.append('mode', selectedMode);
      feedback('upload-status', 'loading', '正在上传并创建任务，请勿重复提交或刷新页面…');
      requestStarted = true;
      const data = await requestJson('/api/tasks', { method: 'POST', body, timeoutMs: 30000 });
      if (!isTaskId(data.id)) throw new ApiError('服务已响应但未返回有效任务编号。', 202, true);
      rememberTask(data.id);
      feedback('upload-status', 'success', `任务 #${taskId} 已接收，当前地址已保留任务编号，刷新可恢复查询。`);
      try { validateTask(data, taskId); renderProgress(data); }
      catch { feedback('task-status', 'info', '已取得任务编号，正在查询完整任务状态。'); }
      byId('task-heading').focus();
      startPolling();
    } catch (error) {
      uncertainSubmission = requestStarted && (error.uncertain === true || !(error instanceof ApiError));
      feedback('upload-status', 'error', `${errorText(error)}${uncertainSubmission ? ' 无法确认是否已创建任务，请先查看历史记录，勿直接再次上传。' : ' 未自动重试提交，请根据提示修正后操作。'}`);
      byId('upload-recovery').hidden = !uncertainSubmission;
    } finally {
      submitting = false;
      syncForm();
    }
  });

  // Restoring an existing task only performs GET requests, independently of health configuration.
  const taskValues = new URLSearchParams(window.location.search).getAll('task_id');
  if (taskValues.length > 0) {
    if (taskValues.length !== 1 || !isTaskId(taskValues[0])) {
      invalidTask = true;
      byId('task-panel').hidden = false;
      byId('task-progress').hidden = true;
      byId('task-progress-text').hidden = true;
      retry.hidden = true;
      byId('task-state').textContent = '无效编号';
      feedback('task-status', 'error', '任务编号无效：task_id 必须为单个正整数。请从历史记录打开正确的进度链接。');
    } else {
      rememberTask(taskValues[0], false);
      startPolling();
    }
  }
  setupHealth((data, state, error = '') => {
    health = data;
    healthState = state;
    healthError = error;
    byId('hybrid-option').disabled = !data?.llm_configured;
    if (state === 'loading') consent.checked = false;
    if (data && !data.llm_configured && mode.value === 'hybrid') mode.value = 'rule';
    byId('llm-config-note').textContent = state === 'loading' ? '正在读取 LLM 配置状态。' : data?.llm_configured
      ? 'LLM 已配置，未验证连通性。'
      : data ? '未配置 LLM，可使用规则模式。' : 'LLM 配置状态未知，暂不能使用模型复核。';
    syncForm();
  });
}

function validateTasks(data, offset) {
  if (!Array.isArray(data.items) || !data.items.every(isRecord) || !isCount(data.total) || data.limit !== 20 || data.offset !== offset) {
    throw new Error('任务列表返回的数据格式不正确，无法展示记录或分页。');
  }
}

function renderTasks(tasks, onDelete) {
  const rows = document.createDocumentFragment();
  for (const task of tasks) {
    const row = element('tr');
    const identity = element('td');
    identity.append(
      element('span', 'task-name', display(task.name, '未命名任务')),
      element('span', 'task-filename', `#${display(task.id, '—')} · ${display(task.filename, '未提供文件名')}`),
      element('span', 'task-filename', `${modes.get(task.mode) ?? display(task.mode)} · 源码文件数：${display(task.file_count)}`),
    );
    if (task.error_message) identity.append(element('p', 'task-error', `错误：${display(task.error_message)}`));
    if (task.warning_message) identity.append(element('p', 'task-warning-text', `警告：${display(task.warning_message)}`));
    const status = element('td');
    status.append(applyBadge(element('span'), task.status, taskStatuses),
      element('span', 'task-filename', isProgress(task.progress) ? `进度 ${task.progress}%` : '进度未提供'));
    const action = element('td');
    const actions = element('div', 'table-actions');
    if (isTaskId(task.id) && ['completed', 'pending', 'running', 'failed'].includes(task.status)) {
      const complete = task.status === 'completed';
      const label = complete ? '查看报告' : task.status === 'failed' ? '查看失败详情' : '查看进度';
      const link = element('a', 'text-link', `${label} →`);
      link.href = `${complete ? '/report' : '/'}?task_id=${encodeURIComponent(String(task.id))}`;
      link.setAttribute('aria-label', `${label}：任务 ${display(task.name, task.id)}`);
      actions.append(link);
      if (complete || task.status === 'failed') {
        const remove = element('button', 'btn btn-delete btn-sm', '删除');
        remove.type = 'button';
        remove.setAttribute('aria-label', `删除任务：${display(task.name, task.id)}`);
        remove.title = '点击后需再次确认，5 秒内未确认会自动取消';
        let confirmTimer = null;
        const resetConfirm = () => {
          window.clearTimeout(confirmTimer);
          remove.dataset.confirm = '';
          remove.classList.remove('is-confirming');
          remove.textContent = '删除';
        };
        remove.addEventListener('click', async () => {
          if (remove.dataset.confirm !== '1') {
            remove.dataset.confirm = '1';
            remove.classList.add('is-confirming');
            remove.textContent = '确认删除';
            confirmTimer = window.setTimeout(resetConfirm, 5000);
            return;
          }
          window.clearTimeout(confirmTimer);
          remove.disabled = true;
          remove.textContent = '删除中…';
          const deleted = await onDelete(task);
          if (!deleted) {
            remove.disabled = false;
            resetConfirm();
          }
        });
        actions.append(remove);
      }
    } else actions.append(element('span', 'small-note', '状态或编号异常，无法打开'));
    action.append(actions);
    row.append(identity, status, element('td', '', formatDate(task.created_at)), element('td', '', formatDate(task.completed_at)), action);
    rows.append(row);
  }
  byId('history-body').replaceChildren(rows);
}

function setupHistory() {
  const limit = 20;
  const refresh = byId('history-refresh');
  const previous = byId('history-prev');
  const next = byId('history-next');
  const results = byId('history-results');
  const empty = byId('history-empty');
  const table = results.querySelector('.table-scroll');
  let offset = 0;
  let total = 0;
  let loading = false;
  async function load(requestedOffset = offset) {
    if (loading) return;
    loading = true;
    offset = requestedOffset;
    refresh.disabled = previous.disabled = next.disabled = true;
    refresh.textContent = '加载中…';
    results.setAttribute('aria-busy', 'true');
    empty.hidden = true;
    table.hidden = true;
    byId('history-body').replaceChildren();
    byId('history-total').textContent = '总数待获取';
    byId('history-page').textContent = '正在加载 · 每页 20 条';
    feedback('history-status', 'loading', '正在读取任务记录…');
    let loaded = false;
    try {
      let data = await requestJson(`/api/tasks?limit=${limit}&offset=${offset}`);
      validateTasks(data, offset);
      if (offset > 0 && offset >= data.total) {
        offset = data.total === 0 ? 0 : Math.floor((data.total - 1) / limit) * limit;
        data = await requestJson(`/api/tasks?limit=${limit}&offset=${offset}`);
        validateTasks(data, offset);
      }
      total = data.total;
      renderTasks(data.items, deleteTask);
      table.hidden = data.items.length === 0;
      empty.hidden = data.items.length !== 0 || total !== 0;
      byId('history-total').textContent = `共 ${total} 条记录`;
      byId('history-page').textContent = total === 0 ? '共 0 条 · 每页 20 条' : `第 ${Math.floor(offset / limit) + 1} / ${Math.ceil(total / limit)} 页 · 每页 20 条`;
      feedback('history-status', data.items.length === 0 && total > 0 ? 'info' : 'success',
        data.items.length === 0 && total > 0 ? '当前页没有记录，数据可能已发生变化，请刷新或切换页面。' :
          total === 0 ? '暂无任务记录。' : `本页 ${data.items.length} 条记录。`);
      loaded = true;
    } catch (error) {
      byId('history-total').textContent = '总数不可用';
      byId('history-page').textContent = '读取失败 · 每页 20 条';
      feedback('history-status', 'error', `${errorText(error)} 未能读取任务记录，不能据此判断记录为空。`);
    } finally {
      loading = false;
      results.setAttribute('aria-busy', 'false');
      refresh.disabled = false;
      refresh.textContent = '刷新记录';
      previous.disabled = !loaded || offset <= 0;
      next.disabled = !loaded || offset + limit >= total;
    }
    return loaded;
  }
  async function deleteTask(task) {
    if (loading) return false;
    try {
      await requestJson(`/api/tasks/${encodeURIComponent(String(task.id))}`, { method: 'DELETE' });
    } catch (error) {
      feedback('history-status', 'error', `${errorText(error)} 任务未删除，请刷新后重试。`);
      return false;
    }
    const refreshed = await load();
    feedback('history-status', refreshed ? 'success' : 'warning',
      refreshed ? `任务 #${task.id} 已删除。` : `任务 #${task.id} 已删除，但列表刷新失败，请点击“刷新记录”。`);
    return true;
  }
  refresh.addEventListener('click', () => { void load(); });
  previous.addEventListener('click', () => { void load(Math.max(0, offset - limit)); });
  next.addEventListener('click', () => { void load(offset + limit); });
  void load();
}

function renderDistribution(id, values, total, lookup) {
  const fragment = document.createDocumentFragment();
  const entries = Object.entries(values);
  if (entries.length === 0) fragment.append(metadata('统计状态', '暂无分类统计'));
  for (const [key, count] of entries) {
    const label = lookup?.get(key.toLowerCase())?.[0] ?? key;
    const group = metadata(label, count);
    const meter = element('meter', 'distribution-meter');
    meter.min = 0;
    meter.max = Math.max(total, 1);
    meter.value = count;
    const proportion = total > 0 ? `${(count / total * 100).toFixed(1)}%` : '0%';
    meter.setAttribute('aria-label', `${label}：${count} / ${total} 条候选，占 ${proportion}`);
    meter.textContent = proportion;
    group.lastElementChild.append(meter);
    fragment.append(group);
  }
  byId(id).replaceChildren(fragment);
}

function findingSection(title, value, className = '') {
  const section = element('section', `finding-section ${className}`.trim());
  section.append(element('h3', '', title), element('p', '', display(value)));
  return section;
}

function renderFinding(finding, index, onReviewSaved) {
  const details = element('details', 'panel finding');
  details.open = index === 0;
  const summary = element('summary');
  const heading = element('span', 'finding-heading');
  heading.append(
    element('span', 'finding-title', `${index + 1}. ${display(finding.vulnerability_type, '未分类候选')}`),
    element('span', 'finding-location', `${display(finding.file_path, '未提供文件路径')} · 行号 ${display(finding.line_number)}`),
  );
  const manualBadge = applyBadge(element('span'), manualStatusOf(finding), manualStatuses);
  const badges = element('span', 'finding-badges');
  badges.append(
    applyBadge(element('span'), finding.decision, decisions),
    applyBadge(element('span'), finding.severity, severities),
    manualBadge,
  );
  summary.append(heading, badges);
  const body = element('div', 'finding-body');
  const meta = element('dl', 'metadata-grid');
  const fields = [
    ['规则 ID', finding.rule_id], ['规则分', finding.rule_score],
    ['模型判断', verdicts.get(String(finding.llm_verdict))?.[0] ?? display(finding.llm_verdict)],
    ['模型置信度', finding.llm_confidence], ['综合分', finding.final_score],
  ];
  fields.forEach(([label, value]) => meta.append(metadata(label, value)));
  body.append(meta, findingSection('判断依据', finding.reason), findingSection('修复建议', finding.suggestion, 'suggestion-section'));

  const manualSection = element('section', 'finding-section manual-review');
  manualSection.append(element('h3', '', '人工复核'));
  const currentLine = element('p', 'manual-current');
  const currentBadge = applyBadge(element('span'), manualStatusOf(finding), manualStatuses);
  currentLine.append('当前结论：', currentBadge);
  const actions = element('div', 'manual-actions');
  const noteId = `manual-note-${finding.id}`;
  const noteLabel = element('label', 'manual-note-label', '复核备注（可选，最多 1000 字）');
  noteLabel.htmlFor = noteId;
  const note = element('textarea', 'form-control manual-note');
  note.id = noteId;
  note.rows = 3;
  note.maxLength = 1000;
  note.value = display(finding.manual_note, '');
  const saveNote = element('button', 'btn btn-outline-primary btn-sm', '保存备注');
  saveNote.type = 'button';
  const cancelEdit = element('button', 'text-link manual-cancel', '取消修改');
  cancelEdit.type = 'button';
  const editActions = element('div', 'manual-edit-actions');
  editActions.append(saveNote, cancelEdit);
  const statusFeedback = element('p', 'feedback manual-feedback');
  statusFeedback.hidden = true;
  const buttons = [];
  let saving = false;
  let editing = manualStatusOf(finding) === 'unreviewed';

  const done = element('div', 'manual-done');
  const doneTitle = element('p', 'manual-done-title');
  const doneBadge = applyBadge(element('span'), manualStatusOf(finding), manualStatuses);
  doneTitle.append('已复核：', doneBadge);
  const doneNote = element('p', 'manual-done-note');
  const editButton = element('button', 'btn btn-outline-primary btn-sm', '修改');
  editButton.type = 'button';
  done.append(
    doneTitle, doneNote, editButton,
    element('p', 'small-note manual-hint', '如需更正结论或备注，点击“修改”。'),
  );

  const editor = element('div', 'manual-editor');
  editor.append(
    currentLine, actions, noteLabel, note, editActions,
    element('p', 'small-note manual-hint', '点击结论按钮会连同备注一起保存。'), statusFeedback,
  );

  function syncView() {
    const reviewed = manualStatusOf(finding) !== 'unreviewed';
    applyBadge(currentBadge, manualStatusOf(finding), manualStatuses);
    applyBadge(doneBadge, manualStatusOf(finding), manualStatuses);
    applyBadge(manualBadge, manualStatusOf(finding), manualStatuses);
    doneNote.textContent = finding.manual_note
      ? `复核备注：${finding.manual_note}` : '未填写复核备注。';
    editor.hidden = reviewed && !editing;
    done.hidden = !reviewed || editing;
    cancelEdit.hidden = !reviewed;
    buttons.forEach((button) => {
      button.classList.toggle('is-current', button.dataset.status === manualStatusOf(finding));
    });
  }

  async function saveManual(status) {
    if (saving) return;
    saving = true;
    [...buttons, note, saveNote, cancelEdit].forEach((control) => { control.disabled = true; });
    statusFeedback.hidden = true;
    try {
      const updated = await requestJson(`/api/findings/${encodeURIComponent(String(finding.id))}`, {
        method: 'PATCH',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ status, note: note.value }),
      });
      if (!isRecord(updated) || !manualStatuses.has(String(updated.manual_status))) {
        throw new Error('人工复核保存结果格式不正确。');
      }
      Object.assign(finding, updated);
      note.value = display(finding.manual_note, '');
      saving = false;
      editing = false;
      [...buttons, note, saveNote, cancelEdit].forEach((control) => { control.disabled = false; });
      syncView();
      if (typeof onReviewSaved === 'function') {
        onReviewSaved(`候选 #${finding.id} 已保存为${manualStatuses.get(String(updated.manual_status))[0]}。`);
      }
    } catch (error) {
      statusFeedback.hidden = false;
      statusFeedback.dataset.state = 'error';
      statusFeedback.textContent = `保存失败：${errorText(error)}`;
      saving = false;
      [...buttons, note, saveNote, cancelEdit].forEach((control) => { control.disabled = false; });
    }
  }
  [
    ['confirmed', '确认漏洞', 'btn-primary'],
    ['false_positive', '标记误报', 'btn-outline-primary'],
    ['unreviewed', '重置为待复核', 'btn-outline-primary'],
  ].forEach(([status, label, className]) => {
    const button = element('button', `btn ${className} btn-sm`, label);
    button.type = 'button';
    button.dataset.status = status;
    button.addEventListener('click', () => { void saveManual(status); });
    buttons.push(button);
    actions.append(button);
  });
  saveNote.addEventListener('click', () => { void saveManual(manualStatusOf(finding)); });
  cancelEdit.addEventListener('click', () => { editing = false; syncView(); });
  editButton.addEventListener('click', () => { editing = true; syncView(); note.focus(); });
  syncView();
  manualSection.append(editor, done);
  body.append(manualSection);

  const codeSection = element('section', 'finding-section');
  codeSection.append(element('h3', '', '关联代码'));
  if (finding.code_snippet !== null && finding.code_snippet !== undefined && finding.code_snippet !== '') {
    const pre = element('pre', 'code-block');
    pre.tabIndex = 0;
    pre.setAttribute('aria-label', '关联代码，可横向滚动；大于号标记候选定位行');
    const code = element('code');
    const start = Number.isSafeInteger(finding.snippet_start_line) && finding.snippet_start_line > 0 ? finding.snippet_start_line : null;
    display(finding.code_snippet).split(/\r\n|\n|\r/).forEach((text, offset) => {
      const lineNumber = start === null ? null : start + offset;
      const hit = lineNumber !== null && lineNumber === finding.line_number;
      const line = element('span', `code-line${hit ? ' is-highlighted' : ''}`);
      const marker = element('span', 'code-marker', hit ? '>' : ' ');
      marker.setAttribute('aria-label', hit ? '候选定位行' : '');
      const number = element('span', 'code-number', lineNumber === null ? '?' : String(lineNumber));
      line.append(marker, number, element('span', 'code-text', text));
      code.append(line);
    });
    pre.append(code);
    codeSection.append(pre, element('p', 'small-note code-note', start === null
      ? '行号信息缺失，请在原文件核对位置。' : '“>”及高亮标记候选定位行。'));
  } else codeSection.append(element('p', 'small-note', '未提供代码片段，请在原文件中核对位置。'));
  body.append(codeSection);
  details.append(summary, body);
  return details;
}

function validateReport(data, taskId) {
  validateTask(data.task, taskId);
  if (!Array.isArray(data.findings) || !data.findings.every(isRecord) ||
      !isRecord(data.summary) || !isCount(data.summary.total) ||
      !['by_severity', 'by_type', 'by_decision'].every((key) => isRecord(data.summary[key]) &&
        Object.values(data.summary[key]).every((count) => isCount(count) && count <= data.summary.total))) {
    throw new Error('报告接口返回的数据不完整，无法展示报告。');
  }
}

function renderFindings(findings) {
  const filter = byId('finding-filter').value;
  const manualFilter = byId('manual-filter').value;
  const onReviewSaved = (message) => {
    updateManualSummary(findings);
    if (byId('manual-filter').value !== 'all') renderFindings(findings);
    feedback('report-status', 'success', message);
  };
  const fragment = document.createDocumentFragment();
  let visible = 0;
  findings.forEach((finding, index) => {
    if (filter !== 'all' && finding.decision !== filter) return;
    if (manualFilter !== 'all' && manualStatusOf(finding) !== manualFilter) return;
    const node = renderFinding(finding, index, onReviewSaved);
    node.open = visible === 0;
    fragment.append(node);
    visible += 1;
  });
  if (visible === 0) {
    const empty = element('div', 'panel empty-state');
    empty.append(element('h3', '', findings.length === 0 ? '报告中暂无候选发现明细' : '当前筛选下没有候选'),
      element('p', '', findings.length === 0 ? '请结合分析范围与任务警告核对源码。' : '可切换筛选条件查看其他候选。'));
    fragment.append(empty);
  }
  const decisionLabel = filter === 'all' ? '全部判定' : decisions.get(filter)?.[0] ?? '未知判定';
  const manualLabel = manualFilter === 'all' ? '全部人工结论' : manualStatuses.get(manualFilter)?.[0] ?? '未知人工结论';
  byId('findings-count').textContent =
    `显示 ${visible} / ${findings.length} 条候选明细 · 判定：${decisionLabel} · 人工：${manualLabel}`;
  byId('report-findings').replaceChildren(fragment);
}

function renderReport(data) {
  const { task, summary, findings } = data;
  byId('report-task-name').textContent = display(task.name, '未命名任务');
  applyBadge(byId('report-task-status'), task.status, taskStatuses);
  byId('report-task-meta').replaceChildren(...taskMetadata(task));
  renderWarning('report-warning', task.warning_message);
  byId('summary-total').textContent = String(summary.total);
  const decisionCounts = Object.fromEntries([...decisions.keys()].map((key) => [key, summary.by_decision[key] ?? 0]));
  renderDistribution('summary-decision', decisionCounts, summary.total, decisions);
  renderDistribution('summary-severity', summary.by_severity, summary.total, severities);
  renderDistribution('summary-type', summary.by_type, summary.total);
  updateManualSummary(findings);
  renderFindings(findings);
}

function setupReport() {
  const values = new URLSearchParams(window.location.search).getAll('task_id');
  const taskId = values[0];
  if (values.length === 0) {
    feedback('report-status', 'info', '请先从历史记录选择已完成任务。');
    return;
  }
  if (values.length !== 1 || !isTaskId(taskId)) {
    feedback('report-status', 'error', '任务编号无效：task_id 必须是单个正整数，不能包含符号、空格或小数。请从历史记录重新选择任务。');
    return;
  }
  const refresh = byId('report-refresh');
  const content = byId('report-content');
  refresh.hidden = false;
  byId('report-progress').hidden = false;
  byId('report-progress').href = `/?task_id=${encodeURIComponent(taskId)}`;
  let loading = false;
  let findings = [];
  async function load() {
    if (loading) return;
    loading = true;
    refresh.disabled = true;
    refresh.textContent = '加载中…';
    content.hidden = true;
    content.setAttribute('aria-busy', 'true');
    feedback('report-status', 'loading', `正在读取任务 #${taskId} 的报告…`);
    try {
      const data = await requestJson(`/api/reports/${encodeURIComponent(taskId)}`);
      validateReport(data, taskId);
      if (data.task.status !== 'completed') throw new Error('任务尚未成功完成，请点击“查看任务进度”查询状态及失败原因。');
      findings = data.findings;
      renderReport(data);
      content.hidden = false;
      feedback('report-status', 'success', `任务 #${taskId} · ${data.summary.total} 条候选，${findings.length} 条明细。`);
    } catch (error) {
      feedback('report-status', 'error', `${errorText(error)} 任务 #${taskId} 已保留，可刷新报告、查看任务进度或返回历史记录；无需重新上传。`);
    } finally {
      loading = false;
      content.setAttribute('aria-busy', 'false');
      refresh.disabled = false;
      refresh.textContent = '刷新报告';
    }
  }
  byId('finding-filter').addEventListener('change', () => renderFindings(findings));
  byId('manual-filter').addEventListener('change', () => renderFindings(findings));
  refresh.addEventListener('click', load);
  void load();
}

const pages = new Map([['home', setupHome], ['history', setupHistory], ['report', setupReport]]);
pages.get(document.body.dataset.page)?.();
