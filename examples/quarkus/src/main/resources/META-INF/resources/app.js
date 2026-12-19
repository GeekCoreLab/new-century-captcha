const $ = id => document.getElementById(id)
const board = $('board')
const modes = $('mode')
let current, settings, response, worker, received, first, last, widget, siteKey
let busy = false, agent = false

async function api(path, body) {
  const res = await fetch('/api/' + path, body ? {
    method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)
  } : {})
  if (!res.ok) throw Error(res.status === 503 ? '待验证题目过多，请稍后再试。' : '请求失败，请检查参数。HTTP ' + res.status)
  return res.json()
}

function readSettings() {
  const data = {}
  for (const el of document.querySelectorAll('#controls input,#controls select')) {
    data[el.id] = el.type === 'checkbox' ? el.checked : ['number','range'].includes(el.type) ? el.valueAsNumber : el.value
  }
  return data
}

function configure() {
  const mode = modes.value
  const pow = ['pow', 'batch-pow'].includes(mode)
  for (const el of document.querySelectorAll('[data-modes]')) el.hidden = !el.dataset.modes.split(' ').includes(mode)
  $('difficultyText').textContent = pow ? '前导零位数' : '难度等级'
  $('difficulty').min = pow ? 6 : 1
  $('difficulty').max = pow ? 16 : 5
  $('difficulty').value = pow ? 10 : 2
  $('toleranceText').textContent = mode === 'svg-rotate' ? '角度容差（°）' : '位置容差（px）'
  update()
}

function update() {
  for (const out of document.querySelectorAll('output')) out.value = $(out.htmlFor[0]).value
  const s = readSettings()
  const notes = {
    'human-verification': s.risk >= s.threshold && !siteKey ?
      '达到二次验证阈值。未配置 Turnstile，手动验证将被拒绝。' : '演示程序仅获授权导出数据。手动验证可能触发二次验证。',
    'adaptive': '风险分 0–30 使用算术题，31–70 使用旋转题，71–100 使用滑块。',
    'svg-slider': '启用轨迹检查后，会分析拖动速度、停顿与方向变化。',
    'svg-rotate': '难度升至 4 或 5 时，实际容差会随之缩小。',
    'svg-math': '难度影响算式、干扰线和噪点数量。',
    coding: '输入节奏决定下一阶段的计算量。测试环境使用较低的 PoW 难度。',
    pow: '浏览器在后台计算 SHA-256。每增加一位，平均计算量翻倍。',
    'batch-pow': '每道子题都需要单独求解，所有答案一起提交。'
  }
  $('note').textContent = notes[s.mode]
}

function clearBoard() {
  worker?.terminate()
  worker = null
  if (widget != null) window.turnstile.remove(widget)
  widget = null
  board.inert = false
  board.replaceChildren()
  first = last = null
  response = () => ''
}

function invalidate() {
  current = null
  clearBoard()
  $('prompt').textContent = '参数已更改，请应用参数并出题。'
  $('tabs').hidden = true
  $('provider').textContent = '—'
  $('time').textContent = ''
  $('submit').disabled = true
  $('submit').textContent = '提交验证'
  show('等待出题', '新参数将在下一题生效。')
}

function show(status, message, kind = '', data = null, elapsed = null) {
  $('status').textContent = status
  $('status').dataset.kind = kind
  $('message').textContent = message
  $('facts').replaceChildren()
  const metadata = data?.metadata || {}
  const facts = [data?.reasonCode, metadata.actor, metadata.riskLevel,
    metadata.trajectoryScore != null ? '轨迹分 ' + metadata.trajectoryScore : '',
    elapsed != null ? elapsed + ' ms' : '']
  for (const text of facts.filter(Boolean)) {
    const item = document.createElement('span')
    item.textContent = text
    $('facts').append(item)
  }
  $('details').hidden = !data
  $('details').open = false
  $('json').textContent = data ? JSON.stringify(data, null, 2) : ''
}

function lock(value) {
  busy = value
  for (const id of ['controls', 'refresh', 'human', 'agent']) $(id).disabled = value
  $('settings').querySelector('[type=reset]').disabled = value
  $('submit').disabled = value || !current
  board.inert = value && !board.querySelector('progress')
}

function tick() {
  if (!current) return
  const seconds = Math.max(0, current.expiresAt - Math.floor(Date.now() / 1000))
  $('time').textContent = seconds ? '剩余 ' + seconds + ' s' : '已过期'
  $('time').classList.toggle('expired', !seconds)
  if (!seconds && !busy) {
    current = null
    worker?.terminate()
    board.inert = true
    $('submit').disabled = true
    $('tabs').hidden = true
    show('已过期', '请换一题后重试。', 'bad')
  }
}

async function issue(scroll = false) {
  if (busy || !$('settings').reportValidity()) return
  invalidate()
  lock(true)
  settings = readSettings()
  $('prompt').textContent = '正在出题…'
  try {
    current = await api('issue', settings)
    received = Date.now()
    agent = false
    render()
    if (scroll && compact.matches) {
      expand(false)
      $('testArea').scrollIntoView()
    }
    show('等待提交', '提交后可查看判定、原因和请求耗时。')
  } catch (error) {
    current = null
    $('prompt').textContent = '出题失败，请重试。'
    show('出题失败', error.message, 'bad')
  } finally {
    lock(false)
  }
}

function add(tag, text = '', parent = board) {
  const el = document.createElement(tag)
  el.textContent = text
  parent.append(el)
  return el
}

function picture(svg, alt, parent) {
  const img = add('img', '', parent)
  img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg)
  img.alt = alt
  return img
}

function slider(m) {
  const puzzle = add('div')
  puzzle.className = 'puzzle'
  picture(m.backgroundSvg, '带缺口的拼图', puzzle)
  const piece = picture(m.pieceSvg, '滑块', puzzle)
  const notch = Math.floor(m.pieceSize / 4)
  piece.style.width = 100 * (m.pieceSize + 2 * notch) / m.width + '%'
  piece.style.top = 100 * (m.y - notch) / m.height + '%'
  const rail = add('div')
  rail.id = 'rail'
  const handle = add('span', '→', rail)
  handle.id = 'handle'
  let x, start, track = []
  function position(value) {
    x = Math.max(0, Math.min(m.width - m.pieceSize, Math.round(value)))
    piece.style.left = 100 * (x - notch) / m.width + '%'
    handle.style.left = 100 * x / m.width + '%'
  }
  position(0)
  function sample(e) {
    if (!start || e.pointerId !== start.pointerId) return
    const scale = m.width / puzzle.clientWidth
    position((e.clientX - start.clientX) * scale)
    const t = Math.round(e.timeStamp - start.timeStamp)
    if (t <= 0) return
    const point = [x, Math.round((e.clientY - start.clientY) * scale), t]
    if (t === track.at(-1)[2]) track.pop()
    track.push(point)
    if (track.length > 1000) track = track.filter((_, i) => i % 2 === 0)
  }
  for (const el of [rail,puzzle]) {
    el.onpointerdown = e => {
      if (!e.isPrimary || e.button !== 0) return
      el.setPointerCapture(e.pointerId)
      start = e
      track = [[0,0,0]]
      position(0)
    }
    el.onpointermove = sample
    el.onpointerup = e => { sample(e); start = null }
    el.onpointercancel = () => { start = null; position(0) }
  }
  response = () => 'x=' + x + (m.requireTrajectory ? ';track=' + track.join('|') : '')
}

function textAnswer(coding) {
  const field = add('input', '', add('label', coding ? '抄写有错的整行代码' : '计算结果'))
  field.required = true
  field.autocomplete = 'off'
  field.spellcheck = false
  field.maxLength = coding ? 256 : 12
  if (!coding) field.inputMode = 'numeric'
  field.oninput = () => {
    last = Date.now()
    first ??= last
  }
  response = () => field.value
}

function render() {
  clearBoard()
  tick()
  const {providerId,metadata:m,difficulty} = current
  $('provider').textContent = providerId
  $('tabs').hidden = m.stage !== 'SLIDER'
  $('human').setAttribute('aria-pressed', !agent)
  $('agent').setAttribute('aria-pressed', agent)
  $('submit').textContent = '提交验证'
  const prompt = $('prompt')
  if (agent) {
    prompt.textContent = '使用临时 Ed25519 密钥签名并验证程序身份'
    add('strong','demo-agent').className = 'key'
    add('div','授权场景 export · 当前场景 ' + settings.scope)
    add('div',settings.allowAutomation ? '本次允许已认证程序' : '本次仅允许真人')
    $('submit').textContent = '测试程序授权'
  } else if (m.stage === 'USER_VERIFICATION') {
    prompt.textContent = '完成 Turnstile 二次验证'
    const slot = add('div')
    const id = current.id
    loadTurnstile().then(() => {
      if (id !== current?.id) return
      widget = window.turnstile.render(slot, {sitekey:siteKey,action:'human_verification',
        cData:m.challenge, callback:token => { if (id === current?.id) verify(token) }})
    }).catch(() => show('加载失败','无法访问 Turnstile，请检查网络。','bad'))
  } else if (m.stage === 'SLIDER' || providerId === 'svg-slider') {
    prompt.textContent = '向右拖动滑块，让拼图与缺口重合'
    slider(m)
  } else if (providerId === 'svg-rotate') {
    prompt.textContent = '拖动下方刻度，让箭头垂直向上'
    const arrow = picture(m.svg, '旋转箭头')
    const label = add('label')
    const value = add('span', '顺时针 0°', label)
    const angle = add('input', '', label)
    Object.assign(angle,{type:'range',max:360,min:0,value:0})
    angle.oninput = () => {
      arrow.style.transform = 'rotate(' + angle.value + 'deg)'
      value.textContent = '顺时针 ' + angle.value + '°'
    }
    response = () => angle.value
  } else if (providerId === 'svg-math') {
    prompt.textContent = '计算图中的算式'
    picture(m.svg, '算术题')
    textAnswer(false)
  } else if (m.stage === 'CODING') {
    prompt.textContent = m.languageDisplayName + ' · 找出拼写错误，保留原错误并抄写'
    add('pre',m.code)
    textAnswer(true)
  } else {
    prompt.textContent = '在浏览器中计算 SHA-256 工作量证明'
    add('strong', (m.count || 1) + ' 道子题 · 每题 ' + difficulty + ' 位前导零')
    const progress = add('progress')
    progress.max = m.count || 1
    progress.value = 0
    progress.setAttribute('aria-label','计算进度')
    add('div','等待计算').id = 'progress'
    $('submit').textContent = '开始计算并验证'
    response = solve
  }
}

function loadTurnstile() {
  if (window.turnstile) return Promise.resolve()
  return new Promise((resolve,reject) => {
    const script = document.createElement('script')
    script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit'
    script.onload = resolve
    script.onerror = reject
    document.head.append(script)
  })
}

function solve() {
  return new Promise((resolve,reject) => {
    worker = new Worker('pow.js')
    const cancel = add('button','取消计算')
    cancel.type = 'button'
    cancel.id = 'cancel'
    cancel.onclick = () => {
      worker.terminate()
      reject(Error('已取消计算。'))
    }
    worker.onmessage = ({data}) => {
      if (data.error) return reject(Error(data.error))
      board.querySelector('progress').value = data.done
      $('progress').textContent = '完成 ' + data.done + ' 题，已计算 ' + data.tries + ' 次'
      if (data.proof) resolve(data.proof)
    }
    worker.onerror = () => reject(Error('浏览器无法启动计算线程。'))
    worker.postMessage(current)
  })
}

async function verify(token) {
  if (!current || busy || (current.metadata.stage === 'USER_VERIFICATION' && !token)) return
  lock(true)
  $('submit').textContent = '验证中…'
  const id = current.id
  try {
    const value = token ?? await response()
    const start = performance.now()
    const result = await api('verify', {id,response:value,agent,received,first,last,submitted:Date.now()})
    const elapsed = Math.round(performance.now() - start)
    current = result.nextChallenge
    $('tabs').hidden = true
    const message = result.valid ? (result.metadata.actor === 'VERIFIED_AUTOMATION' ?
      '程序签名有效，当前场景和调用策略均已授权。' : '服务端已接受本次验证。') : result.message
    show(result.valid ? '验证通过' : current ? '等待二次验证' : '验证未通过', message,
      result.valid ? 'ok' : current ? '' : 'bad', result, elapsed)
    if (current) {
      render()
      if (compact.matches) $('testArea').scrollIntoView()
    }
    else {
      $('time').textContent = '已提交'
      $('submit').textContent = result.valid ? '验证通过 · 换一题继续' : '未通过 · 换一题重试'
      document.querySelector('.result').scrollIntoView({block:'nearest'})
    }
  } catch (error) {
    current = null
    show('验证失败',error.message,'bad')
    $('submit').textContent = '请换一题重试'
  } finally {
    worker?.terminate()
    $('cancel')?.remove()
    lock(false)
    if (!current) {
      board.inert = true
      $('tabs').hidden = true
    }
    if (current?.metadata.stage === 'USER_VERIFICATION') {
      $('submit').textContent = '等待 Turnstile 验证'
      $('submit').disabled = true
    }
  }
}

const compact = matchMedia('(max-width:740px)')
function expand(open) {
  $('controls').hidden = !open
  $('expand').textContent = open ? '收起参数' : '展开参数'
  $('expand').setAttribute('aria-expanded', String(open))
}
expand(!compact.matches)
compact.onchange = () => expand(!compact.matches)
$('expand').onclick = () => expand($('controls').hidden)

$('settings').oninput = e => {
  if (e.target === modes) configure()
  else update()
  invalidate()
}
$('settings').onsubmit = e => {e.preventDefault(); issue(true)}
$('settings').onreset = () => queueMicrotask(() => {configure();issue()})
$('refresh').onclick = () => issue(true)
$('attempt').onsubmit = e => {e.preventDefault();verify()}
for (const id of ['human','agent']) $(id).onclick = () => {
  if (current && !busy) {agent = id === 'agent'; render()}
}
setInterval(tick, 500)
configure()
try {
  const cfg = await api('config')
  siteKey = cfg.siteKey
  for (const lang of cfg.languages) $('language').add(new Option(lang.name,lang.id))
  $('service').textContent = 'Quarkus 已连接'
  $('service').className = 'live'
  update()
  await issue()
} catch {
  $('service').textContent = '服务未连接'
  show('连接失败','请检查 Quarkus 服务后刷新页面。','bad')
}
