# 基准 Fund Scope

基准是面向中国基金投资者的基金与 ETF 数据看板。它提供基金搜索、市场概览、基金/ETF 详情、个人交易账本和受保护的总管理后台。市场数据由管理员主动同步，页面不使用测试行情或虚构持仓。

## 功能范围

- 邮箱注册、登录及首位管理员初始化。
- 基金代码、名称、拼音缩写的模糊搜索。
- 基金市场、分类列表、正收益和 ETF 折溢价信号。
- 基金净值、ETF 行情、前十大股票持仓及历史数据的真实来源展示。
- 用户买入、卖出、持仓成本、浮动盈亏和已实现盈亏计算。
- 总管理后台：用户、审计、Clawby 配置和市场同步。

## 安全与数据边界

仓库**不包含**任何运行数据：没有管理员账户、普通账户、会话、交易记录、基金缓存、Clawby API Key 或其加密密文。`server/data/`、`.env` 与部署环境文件均由 Git 忽略。

首次在服务器启动后，应用会生成空白状态。请从网页的“登录 / 注册”创建首位管理员，再登录总管理后台填写 Clawby API 地址与 Key。该 Key 只会通过服务端接收，并以 AES-256-GCM 加密后存入服务器专用数据目录；页面只显示掩码。

生产环境必须：

- 设置固定、私有的 `APP_ENCRYPTION_KEY`。
- 使用 HTTPS 反向代理。生产 Cookie 会自动标记为 `Secure`。
- 将 API 保持在 `127.0.0.1`，仅由 Nginx 反向代理，不要直接暴露 `8787` 端口。
- 定期备份 `/var/lib/jizhun/app.json`，它包含账户、配置和用户账本。

## 本地开发

```bash
cp .env.example .env.local
npm install
npm run dev -- --host 127.0.0.1 --port 4173
```

访问 `http://127.0.0.1:4173`。本地需要可用的 Clawby/AkShare 运行时才可执行市场同步；在 `.env.local` 中配置 `AK_PYTHON` 和 `AK_SCRIPT`。未配置时，后台会清楚提示同步失败，不会生成替代数据。

验证构建：

```bash
npm run build
node --check server/index.mjs
```

## 服务器部署

支持 Ubuntu/Debian + systemd + Nginx。推荐把项目克隆到 `/srv/jizhun`，并先安装 Node.js 20+、Git、Nginx、Certbot 和基础构建工具。

```bash
sudo apt update
sudo apt install -y nginx git curl ca-certificates certbot python3-certbot-nginx
git clone https://github.com/RenYuKe-CN/jizhun.git /srv/jizhun
cd /srv/jizhun
chmod +x scripts/server-manage.sh
scripts/server-manage.sh first-deploy fund.example.com
```

`first-deploy` 会：

1. 使用锁定版本安装 Node 依赖并构建前端。
2. 创建服务器专用的 `/etc/jizhun.env` 与随机 `APP_ENCRYPTION_KEY`。
3. 创建 `/var/lib/jizhun` 作为 Git 外的数据目录。
4. 安装并启动 `jizhun.service`，安装 Nginx 站点配置。

随后为域名签发 HTTPS 证书：

```bash
sudo certbot --nginx -d fund.example.com
```

在服务器安装 Clawby/AkShare 运行时后，修改 `/etc/jizhun.env` 中的 `AK_PYTHON` 与 `AK_SCRIPT` 为真实路径，再执行：

```bash
sudo systemctl restart jizhun
```

## 日常运维

所有命令均在项目目录执行：

```bash
# 推送新版本后部署 main 分支更新；更新前会自动备份应用数据
scripts/server-manage.sh update main

# 查看服务、Nginx 和 API 健康状态
scripts/server-manage.sh status

# 实时查看 API 日志
scripts/server-manage.sh logs

# 手动创建数据备份
scripts/server-manage.sh backup

# 重启 API
scripts/server-manage.sh restart
```

备份存于 `/var/lib/jizhun/backups/`，不会推送到 GitHub。执行更新前，请确认工作树无未提交的服务器本地改动；所有环境配置都应保留在 `/etc/jizhun.env`，而不是项目文件中。

## 数据来源说明

- 开放式基金净值：`fund_open_fund_daily_em`
- ETF 实时行情、IOPV 和折溢价：`fund_etf_spot_em`
- 基金名称索引：`fund_name_em`
- 季度股票持仓：`fund_portfolio_hold_em`
- ETF 历史行情：`fund_etf_hist_em`

季度股票持仓只覆盖有公开股票持仓披露的基金。指数、债券、货币、部分跨境 ETF 不一定适用；无记录时应用会显示明确的数据可用性说明。`持股数` 的数据源单位为“万股”，`持仓市值`为“万元”。

不构成投资建议。
