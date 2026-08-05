import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import express from 'express'

const execFileAsync = promisify(execFile)
const app = express()
const port = Number(process.env.API_PORT || 8787)
const host = process.env.API_HOST || '127.0.0.1'
const root = process.cwd()
const dataDir = process.env.APP_DATA_DIR ? path.resolve(process.env.APP_DATA_DIR) : path.join(root, 'server', 'data')
const dataPath = path.join(dataDir, 'app.json')
const defaultKey = crypto.createHash('sha256').update(`${root}:local-development-key`).digest()
const encryptionKey = /^[a-f0-9]{64}$/i.test(process.env.APP_ENCRYPTION_KEY || '')
  ? Buffer.from(process.env.APP_ENCRYPTION_KEY, 'hex')
  : defaultKey

fs.mkdirSync(dataDir, { recursive: true })

function initialState() {
  return { users: [], sessions: [], integrations: {}, audit: [], syncRuns: [], funds: [], etfs: [], fundIndex: [], transactions: [], fundDetails: {}, marketUpdatedAt: null, marketSources: {}, createdAt: new Date().toISOString() }
}
function load() { try { return JSON.parse(fs.readFileSync(dataPath, 'utf8')) } catch { return initialState() } }
let db = load()
db.fundIndex ||= []
db.funds ||= []
db.etfs ||= []
db.syncRuns ||= []
db.transactions ||= []
db.fundDetails ||= {}
db.marketSources ||= {}
let migratedDetailErrors = false
for (const details of Object.values(db.fundDetails)) {
  for (const [kind, status] of Object.entries(details)) {
    if (status?.error?.includes('Command failed:') || status?.error?.includes('NotOpenSSLWarning') || (kind === 'holdings' && status?.error === 'fund_portfolio_hold_em 未返回有效记录')) {
      status.error = kind === 'history'
        ? '历史行情数据源暂时不可用，已保留最新实时行情；稍后会自动重试。'
        : '该基金当前没有可用的季度前十大股票持仓披露。'
      status.updatedAt = '1970-01-01T00:00:00.000Z'
      migratedDetailErrors = true
    }
  }
}
if (migratedDetailErrors) save()
if (!Object.keys(db.marketSources).length && db.marketUpdatedAt) {
  db.marketSources = {
    openFunds: { name: '开放式基金净值', source: 'fund_open_fund_daily_em', records: db.funds.length, updatedAt: db.marketUpdatedAt, status: db.funds.length ? 'success' : 'empty' },
    etfs: { name: 'ETF 现货行情', source: 'fund_etf_spot_em', records: db.etfs.length, updatedAt: db.marketUpdatedAt, status: db.etfs.length ? 'success' : 'empty' },
  }
  save()
}
// ETF columns changed names upstream. Do not present values produced by the old mapping as real zeroes.
if (db.marketDataContractVersion !== 2) {
  db.etfs = db.etfs.map((fund) => ({ ...fund, iopv: null, premium: null }))
  db.marketDataContractVersion = 2
  save()
}
function save() { fs.writeFileSync(dataPath, JSON.stringify(db, null, 2), { mode: 0o600 }) }
function id() { return crypto.randomUUID() }
function now() { return new Date().toISOString() }
function parseCookies(req) { return Object.fromEntries((req.headers.cookie || '').split(';').filter(Boolean).map((part) => { const [key, ...value] = part.trim().split('='); return [key, decodeURIComponent(value.join('='))] })) }
function passwordHash(password, salt = crypto.randomBytes(16).toString('hex')) { return new Promise((resolve, reject) => crypto.scrypt(password, salt, 64, (error, derived) => error ? reject(error) : resolve(`${salt}:${derived.toString('hex')}`))) }
async function matchesPassword(password, stored) { const [salt, value] = stored.split(':'); const hashed = await passwordHash(password, salt); return crypto.timingSafeEqual(Buffer.from(hashed.split(':')[1], 'hex'), Buffer.from(value, 'hex')) }
function encrypt(plain) { const iv = crypto.randomBytes(12); const cipher = crypto.createCipheriv('aes-256-gcm', encryptionKey, iv); const ciphertext = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]); return { iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64'), ciphertext: ciphertext.toString('base64') } }
function decrypt(secret) { const decipher = crypto.createDecipheriv('aes-256-gcm', encryptionKey, Buffer.from(secret.iv, 'base64')); decipher.setAuthTag(Buffer.from(secret.tag, 'base64')); return Buffer.concat([decipher.update(Buffer.from(secret.ciphertext, 'base64')), decipher.final()]).toString('utf8') }
function mask(key) { return key.length < 8 ? '••••' : `${key.slice(0, 3)}••••••••${key.slice(-4)}` }
function audit(user, action, metadata = {}) { db.audit.unshift({ id: id(), at: now(), userId: user?.id || null, actor: user?.email || 'system', action, metadata }); db.audit = db.audit.slice(0, 200); save() }
function currentUser(req) { const token = parseCookies(req).fundscope_session; const session = db.sessions.find((row) => row.token === token && row.expiresAt > now()); return session ? db.users.find((user) => user.id === session.userId) : null }
function requireUser(req, res, next) { const user = currentUser(req); if (!user || user.disabled) return res.status(401).json({ error: '请先登录' }); req.user = user; next() }
function requireAdmin(req, res, next) { requireUser(req, res, () => req.user.role === 'super_admin' ? next() : res.status(403).json({ error: '需要管理员权限' })) }
function setSession(res, user) { const token = crypto.randomBytes(32).toString('base64url'); db.sessions = db.sessions.filter((session) => session.userId !== user.id); db.sessions.push({ token, userId: user.id, expiresAt: new Date(Date.now() + 7 * 86400e3).toISOString() }); save(); res.cookie('fundscope_session', token, { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 7 * 86400e3, path: '/' }) }

app.use(express.json({ limit: '100kb' }))
app.use((req, res, next) => {
  const allowedOrigin = process.env.APP_ORIGIN || 'http://127.0.0.1:4173'
  if (req.headers.origin === allowedOrigin) {
    res.header('Access-Control-Allow-Origin', allowedOrigin)
    res.header('Access-Control-Allow-Credentials', 'true')
    res.header('Access-Control-Allow-Headers', 'Content-Type')
  }
  if (req.method === 'OPTIONS') return res.sendStatus(204)
  next()
})

app.get('/api/health', (_, res) => res.json({ ok: true, mode: process.env.APP_ENCRYPTION_KEY ? 'configured' : 'local-development', setupRequired: db.users.length === 0 }))
app.post('/api/auth/setup', async (req, res) => { if (db.users.length) return res.status(409).json({ error: '管理员已初始化，请登录' }); const { email, password, displayName = '管理员' } = req.body || {}; if (!/^\S+@\S+\.\S+$/.test(email || '') || String(password || '').length < 10) return res.status(400).json({ error: '请输入有效邮箱与至少 10 位密码' }); const user = { id: id(), email: email.toLowerCase(), passwordHash: await passwordHash(password), displayName, role: 'super_admin', createdAt: now(), disabled: false }; db.users.push(user); setSession(res, user); audit(user, '初始化首位管理员'); res.status(201).json({ user: publicUser(user) }) })
app.post('/api/auth/register', async (req, res) => { const { email, password, displayName = '' } = req.body || {}; if (!/^\S+@\S+\.\S+$/.test(email || '') || String(password || '').length < 10) return res.status(400).json({ error: '请输入有效邮箱与至少 10 位密码' }); if (db.users.some((user) => user.email === email.toLowerCase())) return res.status(409).json({ error: '该邮箱已注册' }); const user = { id: id(), email: email.toLowerCase(), passwordHash: await passwordHash(password), displayName: displayName || email.split('@')[0], role: 'user', createdAt: now(), disabled: false }; db.users.push(user); setSession(res, user); audit(user, '注册账户'); res.status(201).json({ user: publicUser(user) }) })
app.post('/api/auth/login', async (req, res) => { const { email, password } = req.body || {}; const user = db.users.find((candidate) => candidate.email === String(email || '').toLowerCase()); if (!user || user.disabled || !(await matchesPassword(String(password || ''), user.passwordHash))) return res.status(401).json({ error: '邮箱或密码错误' }); setSession(res, user); audit(user, '登录'); res.json({ user: publicUser(user) }) })
app.post('/api/auth/logout', requireUser, (req, res) => { db.sessions = db.sessions.filter((session) => session.userId !== req.user.id); save(); res.clearCookie('fundscope_session', { path: '/' }); res.json({ ok: true }) })
app.get('/api/me', (req, res) => { const user = currentUser(req); res.json({ user: user ? publicUser(user) : null }) })
function publicUser(user) { return { id: user.id, email: user.email, displayName: user.displayName, role: user.role } }

function round(value, digits = 2) { const factor = 10 ** digits; return Math.round((value + Number.EPSILON) * factor) / factor }
function numeric(value) { const parsed = Number(String(value ?? '').replace(/[% ,]/g, '')); return Number.isFinite(parsed) ? parsed : null }
function quoteFor(code) { const record = db.etfs.find((fund) => fund.code === code) || db.funds.find((fund) => fund.code === code); return record && Number.isFinite(record.price) ? { price: record.price, change: record.change } : null }
function portfolioLedger(userId, additionalTransactions = []) {
  const transactions = [...db.transactions.filter((transaction) => transaction.userId === userId), ...additionalTransactions].sort((a, b) => a.tradeDate.localeCompare(b.tradeDate) || a.createdAt.localeCompare(b.createdAt))
  const positions = new Map()
  for (const transaction of transactions) {
    const position = positions.get(transaction.fundCode) || { code: transaction.fundCode, name: transaction.fundName, type: transaction.fundType, quantity: 0, costBasis: 0, realizedProfit: 0 }
    if (transaction.side === 'buy') { position.costBasis += transaction.quantity * transaction.price; position.quantity += transaction.quantity }
    else {
      if (transaction.quantity > position.quantity + 0.000001) return { transactions, positions, invalidSale: transaction }
      const averageCost = position.costBasis / position.quantity
      position.realizedProfit += (transaction.price - averageCost) * transaction.quantity
      position.costBasis -= averageCost * transaction.quantity
      position.quantity -= transaction.quantity
      if (position.quantity < 0.000001) { position.quantity = 0; position.costBasis = 0 }
    }
    positions.set(transaction.fundCode, position)
  }
  return { transactions, positions, invalidSale: null }
}
function portfolioFor(userId) {
  const { transactions, positions, invalidSale } = portfolioLedger(userId)
  if (invalidSale) throw new Error(`交易流水异常：${invalidSale.fundName} 在 ${invalidSale.tradeDate} 的卖出份额超过当日可用持仓`)
  const active = [...positions.values()].filter((position) => position.quantity > 0).map((position) => { const quote = quoteFor(position.code); const latestPrice = quote?.price ?? null; const marketValue = latestPrice === null ? null : position.quantity * latestPrice; const unrealizedProfit = marketValue === null ? null : marketValue - position.costBasis; return { ...position, averageCost: round(position.costBasis / position.quantity, 4), latestPrice, change: quote?.change ?? null, marketValue: marketValue === null ? null : round(marketValue), unrealizedProfit: unrealizedProfit === null ? null : round(unrealizedProfit), unrealizedReturn: unrealizedProfit === null || !position.costBasis ? null : round(unrealizedProfit / position.costBasis * 100), realizedProfit: round(position.realizedProfit) } })
  const valued = active.filter((position) => position.marketValue !== null)
  const totalMarketValue = valued.reduce((sum, position) => sum + position.marketValue, 0)
  return { positions: active.map((position) => ({ ...position, weight: position.marketValue !== null && totalMarketValue ? round(position.marketValue / totalMarketValue * 100, 1) : null })), transactions: [...transactions].reverse(), summary: { totalMarketValue: valued.length ? round(totalMarketValue) : null, totalCost: round(active.reduce((sum, position) => sum + position.costBasis, 0)), unrealizedProfit: valued.length ? round(valued.reduce((sum, position) => sum + position.unrealizedProfit, 0)) : null, realizedProfit: round([...positions.values()].reduce((sum, position) => sum + position.realizedProfit, 0)), holdings: active.length, unpricedHoldings: active.length - valued.length } }
}
app.get('/api/portfolio', requireUser, (req, res) => { try { res.json(portfolioFor(req.user.id)) } catch (error) { res.status(409).json({ error: error.message }) } })
app.post('/api/portfolio/transactions', requireUser, (req, res) => { const { fundCode, side, quantity, price, tradeDate } = req.body || {}; const code = String(fundCode || '').trim(); const parsedQuantity = Number(quantity); const parsedPrice = Number(price); if (!/^\d{6}$/.test(code) || !['buy', 'sell'].includes(side) || !Number.isFinite(parsedQuantity) || parsedQuantity <= 0 || !Number.isFinite(parsedPrice) || parsedPrice <= 0) return res.status(400).json({ error: '请填写有效的基金代码、买卖方向、价格和份额' }); const fund = db.fundIndex.find((item) => item.code === code); if (!fund) return res.status(404).json({ error: '未找到该基金代码，请先在基金市场确认代码' }); const transaction = { id: id(), userId: req.user.id, fundCode: code, fundName: fund.name, fundType: fund.type, side, quantity: round(parsedQuantity, 4), price: round(parsedPrice, 4), tradeDate: /^\d{4}-\d{2}-\d{2}$/.test(tradeDate || '') ? tradeDate : now().slice(0, 10), createdAt: now() }; const ledger = portfolioLedger(req.user.id, [transaction]); if (ledger.invalidSale) return res.status(400).json({ error: `可卖份额不足：${ledger.invalidSale.tradeDate} 当日尚未持有足够的 ${ledger.invalidSale.fundName} 份额` }); db.transactions.push(transaction); save(); audit(req.user, side === 'buy' ? '记录基金买入' : '记录基金卖出', { code, quantity: transaction.quantity, price: transaction.price }); res.status(201).json({ transaction, portfolio: portfolioFor(req.user.id) }) })
app.delete('/api/portfolio/transactions/:id', requireUser, (req, res) => { const index = db.transactions.findIndex((transaction) => transaction.id === req.params.id && transaction.userId === req.user.id); if (index === -1) return res.status(404).json({ error: '未找到这条交易记录' }); const [transaction] = db.transactions.splice(index, 1); const ledger = portfolioLedger(req.user.id); if (ledger.invalidSale) { db.transactions.splice(index, 0, transaction); return res.status(400).json({ error: '无法删除这笔交易：会导致后续卖出记录的可卖份额不足，请先删除或调整后续卖出记录' }) } save(); audit(req.user, '删除基金交易记录', { code: transaction.fundCode, side: transaction.side }); res.json({ ok: true, portfolio: portfolioFor(req.user.id) }) })

app.get('/api/admin/overview', requireAdmin, (_, res) => res.json({ users: db.users.length, integrations: Object.keys(db.integrations).length, latestSync: db.syncRuns[0] || null, audit: db.audit.slice(0, 8), encryptionMode: process.env.APP_ENCRYPTION_KEY ? 'APP_ENCRYPTION_KEY' : 'local-development-key', market: { updatedAt: db.marketUpdatedAt, fundRecords: db.funds.length, etfRecords: db.etfs.length, sources: db.marketSources } }))
app.get('/api/admin/users', requireAdmin, (_, res) => res.json({ users: db.users.map(({ passwordHash, ...user }) => user) }))
app.get('/api/admin/integrations/clawby', requireAdmin, (_, res) => { const item = db.integrations.clawby; res.json({ configured: Boolean(item), baseUrl: item?.baseUrl || 'https://api.openclawby.com', maskedKey: item?.maskedKey || null, lastTestedAt: item?.lastTestedAt || null, lastTestResult: item?.lastTestResult || null }) })
app.put('/api/admin/integrations/clawby', requireAdmin, (req, res) => { const { apiKey, baseUrl = 'https://api.openclawby.com' } = req.body || {}; const previous = db.integrations.clawby; const replacingKey = typeof apiKey === 'string' && apiKey.length > 0; if ((!previous && !replacingKey) || (replacingKey && apiKey.length < 12) || !/^https:\/\//.test(baseUrl)) return res.status(400).json({ error: '请填写有效的 HTTPS API 地址和 Key' }); db.integrations.clawby = { baseUrl: baseUrl.replace(/\/$/, ''), maskedKey: replacingKey ? mask(apiKey) : previous.maskedKey, secret: replacingKey ? encrypt(apiKey) : previous.secret, updatedAt: now(), updatedBy: req.user.id, lastTestedAt: replacingKey ? null : previous.lastTestedAt, lastTestResult: replacingKey ? null : previous.lastTestResult }; save(); audit(req.user, '更新 Clawby 集成配置', { baseUrl, keyRotated: replacingKey }); res.json({ ok: true, maskedKey: db.integrations.clawby.maskedKey }) })
app.post('/api/admin/integrations/clawby/test', requireAdmin, async (req, res) => { const item = db.integrations.clawby; if (!item) return res.status(400).json({ error: '请先保存 Clawby API Key' }); try { const response = await fetch(`${item.baseUrl}/api/account`, { headers: { 'X-API-Key': decrypt(item.secret) }, signal: AbortSignal.timeout(10000) }); const payload = await response.json().catch(() => ({})); item.lastTestedAt = now(); item.lastTestResult = response.ok ? { ok: true, plan: payload.plan || '已连接', remaining: payload?.credits?.remaining ?? null } : { ok: false, status: response.status, message: payload?.error || '认证或服务错误' }; save(); audit(req.user, '测试 Clawby 连接', { ok: response.ok, status: response.status }); if (!response.ok) return res.status(502).json({ error: 'Clawby 拒绝连接', detail: item.lastTestResult }); res.json({ ok: true, result: item.lastTestResult }) } catch (error) { item.lastTestedAt = now(); item.lastTestResult = { ok: false, message: error.message }; save(); audit(req.user, '测试 Clawby 连接失败'); res.status(502).json({ error: '无法连接 Clawby', detail: error.message }) } })
const akPython = process.env.AK_PYTHON || path.join(process.env.HOME || '', '.clawby/akvenv/bin/python')
const akScript = process.env.AK_SCRIPT || '/Users/renyuke/.codex/skills/clawby-data/akdata/ak.py'
async function runAkData(name, params = {}, timeoutSeconds = 120) {
  const allowed = new Set(['symbol', 'period', 'start_date', 'end_date', 'adjust', 'indicator', 'date'])
  const args = [akScript, 'call', name]
  for (const [key, value] of Object.entries(params)) {
    if (!allowed.has(key) || value === undefined || value === null || value === '') continue
    args.push(`--${key}`, String(value))
  }
  args.push('--raw', '--timeout', String(timeoutSeconds))
  const { stdout } = await execFileAsync(akPython, args, { timeout: (timeoutSeconds + 10) * 1000, maxBuffer: 32 * 1024 * 1024 })
  const payload = JSON.parse(stdout)
  const rows = Array.isArray(payload?.data) ? payload.data : payload?.data?.rows || []
  if (!rows.length) throw new Error(`${name} 未返回有效记录`)
  if (Array.isArray(rows[0])) {
    const columns = payload?.colnames || payload?.data?.colnames || []
    return rows.map((row) => Object.fromEntries(columns.map((column, index) => [column, row[index]])))
  }
  return rows
}
function detailStatus(data, source, error = null) { return { data, source, updatedAt: now(), error } }
function sourceMessage(name, error) {
  const message = String(error?.message || error || '')
  if (name === 'fund_portfolio_hold_em' && message.includes('未返回有效记录')) return '该基金当前没有可用的季度前十大股票持仓披露。指数、债券、货币及部分跨境 ETF 不适用该股票持仓接口。'
  if (name === 'fund_etf_hist_em') return 'ETF 历史行情数据源暂时不可用，已保留最新实时行情；稍后会自动重试。'
  return `${name} 数据源暂时不可用，稍后会自动重试。`
}
function normalizeHistory(rows, isEtf) {
  return rows.map((row) => {
    const date = String(row['日期'] || row['净值日期'] || '')
    const value = numeric(row[isEtf ? '收盘' : '单位净值'])
    return { date, value, change: numeric(row['涨跌幅'] || row['日增长率']) }
  }).filter((row) => row.date && row.value !== null).sort((a, b) => a.date.localeCompare(b.date))
}
function normalizeHoldings(rows) {
  // Eastmoney exposes this fund disclosure interface in 10k shares and 10k CNY.
  return rows.map((row) => ({ rank: numeric(row['序号']), code: String(row['股票代码'] || ''), name: String(row['股票名称'] || ''), weight: numeric(row['占净值比例']), shares: numeric(row['持股数']), sharesUnit: '万股', marketValue: numeric(row['持仓市值']), marketValueUnit: '万元', quarter: String(row['季度'] || '') })).filter((row) => row.name)
}
async function loadLatestHoldings(code) {
  const currentYear = new Date().getFullYear()
  let lastError
  for (const year of [currentYear, currentYear - 1]) {
    try {
      return await runAkData('fund_portfolio_hold_em', { symbol: code, date: String(year) }, 40)
    } catch (error) {
      lastError = error
    }
  }
  throw lastError || new Error('fund_portfolio_hold_em 未返回有效记录')
}
async function refreshFundDetails(code, isEtf) {
  const current = db.fundDetails[code] || {}
  const year = String(new Date().getFullYear())
  const startDate = `${year}0101`
  const endDate = now().slice(0, 10).replace(/-/g, '')
  const [history, holdings] = await Promise.allSettled([
    isEtf ? runAkData('fund_etf_hist_em', { symbol: code, period: 'daily', start_date: startDate, end_date: endDate, adjust: 'qfq' }, 40) : runAkData('fund_open_fund_info_em', { symbol: code, indicator: '单位净值走势', period: '1年' }, 40),
    loadLatestHoldings(code),
  ])
  current.history = history.status === 'fulfilled'
    ? detailStatus(normalizeHistory(history.value, isEtf), isEtf ? 'fund_etf_hist_em' : 'fund_open_fund_info_em')
    : current.history?.data?.length
      ? current.history
      : detailStatus([], isEtf ? 'fund_etf_hist_em' : 'fund_open_fund_info_em', sourceMessage(isEtf ? 'fund_etf_hist_em' : 'fund_open_fund_info_em', history.reason))
  current.holdings = holdings.status === 'fulfilled'
    ? detailStatus(normalizeHoldings(holdings.value), 'fund_portfolio_hold_em')
    : current.holdings?.data?.length
      ? current.holdings
      : detailStatus([], 'fund_portfolio_hold_em', sourceMessage('fund_portfolio_hold_em', holdings.reason))
  db.fundDetails[code] = current
  save()
  return current
}
function detailsNeedRefresh(details) {
  const refreshed = [details?.history?.updatedAt, details?.holdings?.updatedAt].filter(Boolean).map((value) => Date.parse(value))
  return !refreshed.length || Math.min(...refreshed) < Date.now() - 6 * 60 * 60 * 1000
}
const detailRefreshes = new Map()
function queueFundDetailsRefresh(code, isEtf) {
  if (detailRefreshes.has(code)) return
  const task = refreshFundDetails(code, isEtf).catch((error) => {
    const previous = db.fundDetails[code] || {}
    db.fundDetails[code] = { ...previous, history: previous.history || detailStatus([], isEtf ? 'fund_etf_hist_em' : 'fund_open_fund_info_em', error.message), holdings: previous.holdings || detailStatus([], 'fund_portfolio_hold_em', error.message) }
    save()
  }).finally(() => detailRefreshes.delete(code))
  detailRefreshes.set(code, task)
}
function latestColumn(row, suffix) { return Object.keys(row).filter((key) => key.endsWith(suffix)).sort().at(-1) }
function normalizeOpenFund(row) {
  const navColumn = latestColumn(row, '-单位净值')
  const accumulatedColumn = latestColumn(row, '-累计净值')
  const price = numeric(row[navColumn])
  const code = String(row['基金代码'] || '').padStart(6, '0')
  return { code, name: String(row['基金简称'] || ''), price, accumulatedNav: numeric(row[accumulatedColumn]), change: numeric(row['日增长率']), purchaseStatus: String(row['申购状态'] || ''), redemptionStatus: String(row['赎回状态'] || ''), fee: String(row['手续费'] || ''), updatedAt: now(), source: 'fund_open_fund_daily_em' }
}
function normalizeEtf(row) {
  const code = String(row['代码'] || row['基金代码'] || '').padStart(6, '0')
  return { code, name: String(row['名称'] || row['基金简称'] || ''), price: numeric(row['最新价']), iopv: numeric(row['IOPV实时估值']), premium: numeric(row['基金折价率']), change: numeric(row['涨跌幅']), volume: numeric(row['成交量']), turnover: numeric(row['成交额']), open: numeric(row['开盘价']), high: numeric(row['最高价']), low: numeric(row['最低价']), previousClose: numeric(row['昨收']), amplitude: numeric(row['振幅']), turnoverRate: numeric(row['换手率']), updatedAt: now(), source: 'fund_etf_spot_em' }
}
function assertMarketContract(funds, etfs) {
  const missing = []
  if (!funds.some((fund) => fund.price !== null)) missing.push('开放式基金单位净值')
  if (!etfs.some((fund) => fund.price !== null)) missing.push('ETF 最新价')
  if (!etfs.some((fund) => fund.iopv !== null)) missing.push('ETF IOPV实时估值')
  if (!etfs.some((fund) => fund.premium !== null)) missing.push('ETF 基金折价率')
  if (missing.length) throw new Error(`数据源字段未对齐：${missing.join('、')}`)
}
async function syncMarket(user) {
  const run = { id: id(), name: '真实基金与 ETF 市场同步', startedAt: now(), finishedAt: null, status: 'running', records: 0, error: null }
  db.syncRuns.unshift(run); save()
  try {
    const [openFunds, etfs] = await Promise.all([runAkData('fund_open_fund_daily_em'), runAkData('fund_etf_spot_em')])
    db.funds = openFunds.map(normalizeOpenFund).filter((fund) => /^\d{6}$/.test(fund.code) && fund.name && fund.price !== null)
    db.etfs = etfs.map(normalizeEtf).filter((fund) => /^\d{6}$/.test(fund.code) && fund.name && fund.price !== null)
    if (!db.funds.length && !db.etfs.length) throw new Error('行情记录无法标准化')
    assertMarketContract(db.funds, db.etfs)
    db.marketUpdatedAt = now()
    db.marketSources = { openFunds: { name: '开放式基金净值', source: 'fund_open_fund_daily_em', records: db.funds.length, updatedAt: db.marketUpdatedAt, status: db.funds.length ? 'success' : 'empty' }, etfs: { name: 'ETF 现货行情', source: 'fund_etf_spot_em', records: db.etfs.length, updatedAt: db.marketUpdatedAt, status: db.etfs.length ? 'success' : 'empty' } }
    run.records = db.funds.length + db.etfs.length; run.status = 'success'; run.finishedAt = now(); run.sources = db.marketSources; save()
    audit(user, '同步真实基金与 ETF 市场数据', { records: run.records }); return run
  } catch (error) { run.status = 'failed'; run.error = error.message; run.finishedAt = now(); save(); audit(user, '真实市场数据同步失败'); throw error }
}
app.post('/api/admin/sync/funds', requireAdmin, async (req, res) => { try { const run = await syncMarket(req.user); res.json({ ok: true, run }) } catch (error) { res.status(502).json({ error: '市场数据同步失败', detail: error.message }) } })
app.get('/api/admin/sync-runs', requireAdmin, (_, res) => res.json({ runs: db.syncRuns.slice(0, 20) }))
function normalizeSearch(value) { return String(value || '').toLowerCase().replace(/[\s\-_.，。·/]/g, '') }
function parseCsv(text) { const rows = []; let row = []; let value = ''; let quoted = false; for (let index = 0; index < text.length; index += 1) { const char = text[index]; if (quoted) { if (char === '"' && text[index + 1] === '"') { value += '"'; index += 1 } else if (char === '"') quoted = false; else value += char } else if (char === '"') quoted = true; else if (char === ',') { row.push(value); value = '' } else if (char === '\n') { row.push(value.replace(/\r$/, '')); rows.push(row); row = []; value = '' } else value += char } if (value || row.length) { row.push(value); rows.push(row) } return rows }
function loadFundIndexFromDisk() { const output = path.join(dataDir, 'fund-index.csv'); if (!fs.existsSync(output)) return false; const [header, ...rows] = parseCsv(fs.readFileSync(output, 'utf8')); if (!header) return false; const positions = Object.fromEntries(header.map((column, index) => [column.replace(/^\uFEFF/, ''), index])); const index = rows.map((row) => ({ code: String(row[positions['基金代码']] || ''), name: String(row[positions['基金简称']] || ''), pinyin: String(row[positions['拼音缩写']] || row[positions['拼音全称']] || ''), type: String(row[positions['基金类型']] || '') })).filter((fund) => fund.code && fund.name); if (index.length < 1000) return false; db.fundIndex = index; save(); return true }
function subsequenceScore(query, target) { let cursor = 0; let distance = 0; for (const char of query) { const index = target.indexOf(char, cursor); if (index === -1) return 0; distance += index - cursor; cursor = index + 1 } return Math.max(1, 35 - distance - Math.max(0, target.length - query.length)) }
function scoreFund(query, fund) { const normalized = normalizeSearch(query); if (!normalized) return 1; const candidates = [fund.code, fund.name, fund.pinyin, fund.type].map(normalizeSearch); let best = 0; for (const candidate of candidates) { if (candidate === normalized) best = Math.max(best, 100); else if (candidate.startsWith(normalized)) best = Math.max(best, 85 - (candidate.length - normalized.length) * .15); else if (candidate.includes(normalized)) best = Math.max(best, 65 - candidate.indexOf(normalized) * .2); else best = Math.max(best, subsequenceScore(normalized, candidate)) } return best }
async function buildFundIndex() { const run = { id: id(), name: '全量基金名称索引', startedAt: now(), finishedAt: null, status: 'running', records: 0, error: null }; db.syncRuns.unshift(run); save(); try { const output = path.join(dataDir, 'fund-index.csv'); await execFileAsync(akPython, [akScript, 'call', 'fund_name_em', '--out', output, '--timeout', '120'], { timeout: 130000, maxBuffer: 4 * 1024 * 1024 }); if (!loadFundIndexFromDisk()) throw new Error('基金名称索引文件为空或格式不正确'); run.records = db.fundIndex.length; run.status = 'success'; run.finishedAt = now(); save(); return run } catch (error) { run.status = 'failed'; run.error = error.message; run.finishedAt = now(); save(); throw error } }
if (db.fundIndex.length < 1000) loadFundIndexFromDisk()
app.get('/api/funds', async (req, res) => { const query = String(req.query.q || '').trim(); try { if (db.fundIndex.length < 1000) await buildFundIndex(); const snapshots = [...db.funds, ...db.etfs]; const data = db.fundIndex.map((fund) => ({ fund, score: scoreFund(query, fund) })).filter((item) => item.score > 0).sort((a, b) => b.score - a.score || a.fund.code.localeCompare(b.fund.code)).slice(0, 30).map(({ fund }) => ({ ...fund, ...(snapshots.find((item) => item.code === fund.code) || {}) })); res.json({ data, updatedAt: db.marketUpdatedAt || null }) } catch (error) { res.status(502).json({ error: '基金索引尚未准备好', detail: error.message }) } })
app.get('/api/market/funds', async (req, res) => {
  const rawScope = String(req.query.scope || 'all')
  const scope = ['all', 'type', 'positive', 'premium', 'subscription', 'updated'].includes(rawScope) ? rawScope : 'all'
  const type = String(req.query.type || '').trim()
  const page = Math.max(1, Number.parseInt(String(req.query.page || '1'), 10) || 1)
  const pageSize = Math.min(100, Math.max(10, Number.parseInt(String(req.query.pageSize || '30'), 10) || 30))
  try {
    if (db.fundIndex.length < 1000) await buildFundIndex()
    const snapshots = [...db.funds, ...db.etfs]
    if (scope === 'subscription') return res.json({ data: [], total: 0, page, pageSize, pending: true, message: '申购状态变化需要至少两次真实市场同步记录进行比较；目前不会根据单次数据推断变化。' })
    let filtered
    if (scope === 'positive') filtered = snapshots.filter((fund) => fund.change !== null && fund.change > 0)
    else if (scope === 'premium') filtered = db.etfs.filter((fund) => fund.premium !== null && Math.abs(fund.premium) >= 1.5)
    else if (scope === 'updated') filtered = snapshots
    else if (scope === 'type' && type) filtered = db.fundIndex.filter((fund) => fund.type === type || fund.type.startsWith(`${type}-`)).map((fund) => ({ ...fund, ...(snapshots.find((item) => item.code === fund.code) || {}) }))
    else filtered = db.fundIndex.map((fund) => ({ ...fund, ...(snapshots.find((item) => item.code === fund.code) || {}) }))
    if ((scope === 'positive' || scope === 'premium' || scope === 'updated') && !db.marketUpdatedAt) return res.json({ data: [], total: 0, page, pageSize, pending: true, message: '尚未同步真实市场行情，请在总管理后台执行“同步真实市场数据”。' })
    const total = filtered.length
    const start = (page - 1) * pageSize
    res.json({ data: filtered.slice(start, start + pageSize), total, page, pageSize, pending: false, message: null })
  } catch (error) { res.status(502).json({ error: '基金市场列表尚未准备好', detail: error.message }) }
})
app.get('/api/market/overview', async (req, res) => {
  try {
    if (db.fundIndex.length < 1000) await buildFundIndex()
    const snapshots = [...db.funds, ...db.etfs]
    const categories = ['股票型', '混合型', '债券型', '指数型', 'QDII'].map((type) => {
      const indexes = db.fundIndex.filter((fund) => fund.type === type || fund.type.startsWith(`${type}-`))
      const quotes = indexes.map((fund) => snapshots.find((item) => item.code === fund.code)).filter(Boolean)
      const changes = quotes.map((fund) => fund.change).filter((value) => value !== null)
      const positive = changes.filter((value) => value > 0).length
      return { type, count: indexes.length, quoted: quotes.length, averageChange: changes.length ? round(changes.reduce((sum, value) => sum + value, 0) / changes.length) : null, positive, changeCount: changes.length }
    }).filter((category) => category.count)
    const etfTurnover = db.etfs.reduce((sum, fund) => sum + (fund.turnover || 0), 0)
    const signals = [
      db.etfs.filter((fund) => fund.premium !== null && Math.abs(fund.premium) >= 1.5).length ? { type: 'premium', title: 'ETF 折溢价异常', text: `${db.etfs.filter((fund) => fund.premium !== null && Math.abs(fund.premium) >= 1.5).length} 只 ETF 的绝对折溢价达到或超过 1.5%。`, tone: 'amber' } : null,
      db.marketUpdatedAt ? { type: 'updated', title: '市场数据已更新', text: `开放式基金与 ETF 行情已于 ${new Date(db.marketUpdatedAt).toLocaleString('zh-CN')} 写入本地数据集。`, tone: 'green' } : null,
    ].filter(Boolean)
    res.json({ updatedAt: db.marketUpdatedAt, totalFunds: db.fundIndex.length, quotedFunds: snapshots.length, positiveFunds: snapshots.filter((fund) => fund.change !== null && fund.change > 0).length, etfTurnover, premiumEtfs: db.etfs.filter((fund) => fund.premium !== null && Math.abs(fund.premium) >= 1.5).length, categories, signals })
  } catch (error) { res.status(502).json({ error: '基金市场概览尚未准备好', detail: error.message }) }
})
app.get('/api/fund/:code', async (req, res) => {
  const code = String(req.params.code || '')
  if (!/^\d{6}$/.test(code)) return res.status(400).json({ error: '基金代码格式不正确' })
  try {
    if (db.fundIndex.length < 1000) await buildFundIndex()
    const index = db.fundIndex.find((fund) => fund.code === code)
    if (!index) return res.status(404).json({ error: '未找到该基金' })
    const snapshot = db.etfs.find((fund) => fund.code === code) || db.funds.find((fund) => fund.code === code) || null
    res.json({ fund: { ...index, snapshot, isEtf: Boolean(db.etfs.find((fund) => fund.code === code)) }, marketUpdatedAt: db.marketUpdatedAt })
  } catch (error) { res.status(502).json({ error: '基金详情尚未准备好', detail: error.message }) }
})
app.get('/api/fund/:code/detail', async (req, res) => {
  const code = String(req.params.code || '')
  if (!/^\d{6}$/.test(code)) return res.status(400).json({ error: '基金代码格式不正确' })
  try {
    if (db.fundIndex.length < 1000) await buildFundIndex()
    const index = db.fundIndex.find((fund) => fund.code === code)
    if (!index) return res.status(404).json({ error: '未找到该基金' })
    const isEtf = Boolean(db.etfs.find((fund) => fund.code === code))
    const details = db.fundDetails[code] || null
    const refreshing = detailsNeedRefresh(details)
    if (refreshing) queueFundDetailsRefresh(code, isEtf)
    res.json({ fund: { code: index.code, name: index.name, isEtf }, history: details?.history || null, holdings: details?.holdings || null, refreshing })
  } catch (error) { res.status(502).json({ error: '基金明细尚未准备好', detail: error.message }) }
})
app.post('/api/admin/sync/fund-index', requireAdmin, async (req, res) => { try { const run = await buildFundIndex(); audit(req.user, '运行全量基金名称索引', { records: run.records }); res.json({ ok: true, run }) } catch (error) { audit(req.user, '全量基金名称索引失败'); res.status(502).json({ error: '基金名称索引失败', detail: error.message }) } })

app.listen(port, host, () => console.log(`FundScope API ready at http://${host}:${port}`))
