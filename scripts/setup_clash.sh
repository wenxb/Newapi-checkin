#!/usr/bin/env bash
set -euo pipefail

PROXY_SUBSCRIPTION_URL="${PROXY_SUBSCRIPTION_URL:-}"

if [[ -z "${PROXY_SUBSCRIPTION_URL}" ]]; then
    echo "[INFO] 未配置 PROXY_SUBSCRIPTION_URL，跳过代理启动，使用直连模式"
    exit 0
fi

PROXY_DIR="${RUNNER_TEMP:-/tmp}/clash-proxy"
mkdir -p "${PROXY_DIR}"
cd "${PROXY_DIR}"

PROXY_PORT="${PROXY_PORT:-7890}"
MIHOMO_VERSION="${MIHOMO_VERSION:-v1.19.0}"

echo "[INFO] 正在下载 mihomo (${MIHOMO_VERSION})..."
ARCHIVE="mihomo-linux-amd64-compatible-${MIHOMO_VERSION}.gz"
BIN_NAME="mihomo-linux-amd64-compatible-${MIHOMO_VERSION}"
if ! curl --retry 3 --retry-delay 3 -fsSL -o "${ARCHIVE}" \
    "https://github.com/MetaCubeX/mihomo/releases/download/${MIHOMO_VERSION}/${ARCHIVE}"; then
    echo "[WARN] 下载 mihomo 失败，继续使用直连模式"
    exit 0
fi

gunzip -f "${ARCHIVE}"
chmod +x "${BIN_NAME}"
MIHOMO_BIN="${PROXY_DIR}/${BIN_NAME}"

PROXY_SUBSCRIPTION_UA="${PROXY_SUBSCRIPTION_UA:-clash.meta}"

echo "[INFO] 正在拉取 Clash 节点配置 (User-Agent: ${PROXY_SUBSCRIPTION_UA})..."
if ! curl --retry 3 --retry-delay 3 -fsSLk -A "${PROXY_SUBSCRIPTION_UA}" -o config.yaml "${PROXY_SUBSCRIPTION_URL}"; then
    echo "[WARN] 拉取订阅失败，继续使用直连模式"
    exit 0
fi

if ! grep -q '^proxies:' config.yaml; then
    echo "[WARN] 订阅内容不是有效的 Clash YAML 配置，继续使用直连模式"
    exit 0
fi

# 确保配置包含 mixed-port、allow-lan、log-level 与 external-controller
sed -i '/^mixed-port:/d' config.yaml
sed -i '/^port:/d' config.yaml
sed -i '/^socks-port:/d' config.yaml
sed -i '/^allow-lan:/d' config.yaml
sed -i '/^log-level:/d' config.yaml
sed -i '/^external-controller:/d' config.yaml
sed -i '/^secret:/d' config.yaml
sed -i "1i mixed-port: ${PROXY_PORT}\nallow-lan: false\nlog-level: warning\nexternal-controller: 127.0.0.1:9090\n" config.yaml

# 优化策略组健康检查参数：缩短检测间隔至 60 秒，测速地址改为高可用 204 地址
sed -i 's|http://www.qualcomm.cn/generate_204|https://www.gstatic.com/generate_204|g' config.yaml
sed -i 's|interval: 86400|interval: 60|g' config.yaml
sed -i 's|interval: 7200|interval: 60|g' config.yaml

# 确保 AgentRouter 域名优先走主代理组（避免被 cn / cn-ip 规则分流到 GitHub Runner 直连）
python3 - <<'PY' || true
import re

with open('config.yaml', 'r', encoding='utf-8') as f:
    text = f.read()

selector = None
m_groups = re.search(r'^proxy-groups:\s*$(.*?)(?=^[a-zA-Z0-9_-]+:|\Z)', text, re.M | re.S)
if m_groups:
    block = m_groups.group(1)
    candidates = re.findall(r'-\s*name:\s*["\']?([^"\'\n]+?)["\']?\s*\n\s+type:\s*select\b', block)
    for pref in ('节点选择', '🔰节点选择', 'Proxy', 'PROXY'):
        if pref in candidates:
            selector = pref
            break
    if not selector and candidates:
        selector = candidates[0]

if selector:
    m_rules = re.search(r'^rules:\s*\n([ \t]*)-\s+', text, re.M)
    if m_rules:
        indent = m_rules.group(1)
        insert_pos = text.find('\n', m_rules.start()) + 1
        extra_rules = (
            f"{indent}- DOMAIN-SUFFIX,air-outer.com,{selector}\n"
            f"{indent}- DOMAIN-SUFFIX,agentrouter.org,{selector}\n"
        )
        if 'DOMAIN-SUFFIX,air-outer.com,' not in text:
            text = text[:insert_pos] + extra_rules + text[insert_pos:]
            with open('config.yaml', 'w', encoding='utf-8') as f:
                f.write(text)
            print(f"[INFO] 已添加 AgentRouter 强制代理规则 -> [{selector}]")
PY

echo "[INFO] 启动 mihomo 代理 (127.0.0.1:${PROXY_PORT})..."
nohup "${MIHOMO_BIN}" -d "${PROXY_DIR}" -f config.yaml > mihomo.log 2>&1 &
MIHOMO_PID=$!
echo "${MIHOMO_PID}" > mihomo.pid
disown "${MIHOMO_PID}"

PROXY_URL="http://127.0.0.1:${PROXY_PORT}"
READY=false
for attempt in $(seq 1 30); do
    if curl -fsS -k -x "${PROXY_URL}" --max-time 10 "https://www.gstatic.com/generate_204" -o /dev/null 2>/dev/null || \
       curl -fsS -k -x "${PROXY_URL}" --max-time 10 "https://www.google.com/generate_204" -o /dev/null 2>/dev/null; then
        READY=true
        break
    fi
    echo "[INFO] 等待代理节点连通 (${attempt}/30)..."
    sleep 2
done

if [[ "${READY}" != "true" ]]; then
    echo "[WARN] 代理健康检查超时，可能节点未就绪，继续执行"
    if [[ -f mihomo.pid ]]; then
        kill "$(cat mihomo.pid)" 2>/dev/null || true
    fi
    exit 0
fi

echo "[SUCCESS] Clash 代理已就绪: ${PROXY_URL}"

# 自动探测策略组并触发延迟测速，过滤伪信息节点并优先选择健康亚太节点
echo "[INFO] 正在对节点池进行健康测速与优选..."
DETECTED_SELECTOR="$(python3 - <<'PY' || true
import json, sys, urllib.request, urllib.parse

base = 'http://127.0.0.1:9090'
META_TYPES = {
    'Selector', 'URLTest', 'Fallback', 'LoadBalance',
    'Direct', 'Reject', 'RejectDrop', 'Compatible', 'Pass'
}
INFO_KEYWORDS = (
    '剩余', '流量', '到期', '过期', '重置', '官网', '网址', '订阅',
    '公告', '通知', '客服', '邀请', 'expire', 'traffic', 'reset', 'website'
)
ASIA_KEYWORDS = (
    'hong kong', '香港', '🇭🇰', 'hk',
    'taiwan', '台湾', '🇹🇼', 'tw',
    'singapore', '新加坡', '狮城', '🇸🇬', 'sg',
    'japan', '日本', '🇯🇵', 'jp',
    'korea', '韩国', '🇰🇷', 'kr',
    'malaysia', '马来', '🇲🇾', 'my',
)
US_KEYWORDS = ('united states', '美国', '🇺🇸', 'us ', 'usa')

def fetch_proxies():
    with urllib.request.urlopen(f'{base}/proxies', timeout=5) as resp:
        return json.loads(resp.read().decode('utf-8')).get('proxies', {})

try:
    proxies = fetch_proxies()
except Exception:
    raise SystemExit(0)

selectors = [
    name for name, info in proxies.items()
    if info.get('type') == 'Selector' and name != 'GLOBAL' and len(info.get('all', [])) > 1
]
url_tests = [
    name for name, info in proxies.items()
    if info.get('type') == 'URLTest'
]

selector = None
for pref in ('节点选择', '🔰节点选择', 'Proxy', 'PROXY'):
    if pref in selectors:
        selector = pref
        break
if not selector and selectors:
    selector = selectors[0]

auto_group = None
for pref in ('自动选择', '♻️ 自动选择', 'Auto'):
    if pref in url_tests:
        auto_group = pref
        break
if not auto_group and url_tests:
    auto_group = url_tests[0]

# 对主选择组与自动选择组触发并发测速
for grp in [g for g in (selector, auto_group) if g]:
    try:
        q = urllib.parse.quote(grp)
        urllib.request.urlopen(
            f'{base}/group/{q}/delay?url=https://www.gstatic.com/generate_204&timeout=4000',
            timeout=8
        ).read()
    except Exception:
        pass

try:
    proxies = fetch_proxies()
except Exception:
    pass

def is_real_node(name):
    info = proxies.get(name, {})
    if info.get('type') in META_TYPES or name in ('DIRECT', 'REJECT'):
        return False
    low = name.lower()
    return not any(k in low for k in INFO_KEYWORDS)

def node_tier(name):
    low = name.lower()
    if any(k in low for k in ASIA_KEYWORDS):
        return 0
    if any(k in low for k in US_KEYWORDS):
        return 2
    return 1

if selector:
    candidates = []
    for name in proxies.get(selector, {}).get('all', []):
        if not is_real_node(name):
            continue
        hist = proxies.get(name, {}).get('history') or []
        delay = hist[-1].get('delay', 0) if hist else 0
        if delay and delay > 0:
            candidates.append((node_tier(name), delay, name))
    candidates.sort()

    target = candidates[0][2] if candidates else (
        auto_group if (auto_group and auto_group in proxies.get(selector, {}).get('all', [])) else None
    )
    if target:
        try:
            q = urllib.parse.quote(selector)
            req = urllib.request.Request(
                f'{base}/proxies/{q}',
                data=json.dumps({'name': target}).encode('utf-8'),
                headers={'Content-Type': 'application/json'},
                method='PUT'
            )
            urllib.request.urlopen(req, timeout=3).read()
            delay_info = f' ({candidates[0][1]}ms)' if candidates else ''
            print(f'[INFO] 已优选初始节点: [{target}]{delay_info}', file=sys.stderr)
        except Exception:
            pass
    print(selector)
PY
)"
if [[ -n "${DETECTED_SELECTOR}" ]]; then
    echo "[INFO] 已识别主策略组: ${DETECTED_SELECTOR}"
fi

# 验证出口节点国家
TRACE="$(curl -fsS -k -x "${PROXY_URL}" --max-time 15 https://www.cloudflare.com/cdn-cgi/trace 2>/dev/null || true)"
if [[ -n "${TRACE}" ]]; then
    EXIT_LOC="$(printf '%s\n' "${TRACE}" | sed -n 's/^loc=//p' | head -n1)"
    echo "[INFO] 代理出口地区: loc=${EXIT_LOC:-unknown}"
fi

if [[ -n "${GITHUB_ENV:-}" ]]; then
    echo "CHECKIN_PROXY_URL=${PROXY_URL}" >> "${GITHUB_ENV}"
    echo "HTTP_PROXY=${PROXY_URL}" >> "${GITHUB_ENV}"
    echo "HTTPS_PROXY=${PROXY_URL}" >> "${GITHUB_ENV}"
    if [[ -n "${DETECTED_SELECTOR}" ]]; then
        echo "CLASH_PROXY_GROUP=${DETECTED_SELECTOR}" >> "${GITHUB_ENV}"
    fi
fi
