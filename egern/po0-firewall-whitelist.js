/*
 * po0 防火墙自动加白 · Egern 原生脚本
 *
 * Egern 的脚本运行模型与 Surge 系不同：入口是 `export default async function(ctx)`，
 * 且没有 $httpClient/$persistentStore/$notification/$done 等全局，只能用 ctx.* API。
 * 因此 Egern 不复用共享脚本 scripts/po0-firewall-whitelist.js，而是本独立文件。
 * 两者业务逻辑保持一致——改动加白/槽位/通知策略时请同步修改两份。
 *
 * 行为（双官方入口 + 先只读 GET 查状态，未加白再 POST /add）：
 * - 同时探测两个官方国内入口（124.221.69.228 + 43.142.1.200），兼容校园网/公司多出口；
 * - 先只读 GET /api/firewall/<token>，确认当前出口不在白名单（或固定槽位不匹配）时
 *   才发 POST /api/firewall/<token>/add[?slot=N]，避免多端轮询触发 HTTP 429 限流；
 * - 带 @slot 固定槽位时优先使用主入口（124.221.69.228），主入口异常再故障转移到备用入口；
 * - 加白粒度为 C 段（/24），匹配用 sameC24() 兼容混杂格式。
 */

const API_BASES = [
  "https://124.221.69.228/api/firewall/",
  "https://43.142.1.200/api/firewall/",
];
const STORE_PREFIX = "po0_fw_";
const HIST_WINDOW_MS = 24 * 3600 * 1000; // 📶 标记的记账窗口

// tokens 分隔符兼容 , ， | ; 、 空白；每段可带 @槽位 后缀
function parseTokens(raw) {
  let str = String(raw || "").trim();
  if (/^["'].*["']$/.test(str)) str = str.slice(1, -1).trim();
  return str
    .split(/[,，|;、\s]+/)
    .map(function (s) {
      return s.trim();
    })
    .filter(function (s) {
      return s.indexOf("pgnfw_") === 0;
    })
    .map(function (s) {
      const at = s.indexOf("@");
      if (at === -1) return { token: s, slot: null, invalidError: null };
      const tok = s.slice(0, at);
      const slotRaw = s.slice(at + 1);
      if (!/^\d+$/.test(slotRaw)) {
        return {
          token: tok,
          slot: null,
          invalidError: "槽位号 '@" + slotRaw + "' 无效（须为数字，如 @0）",
        };
      }
      return { token: tok, slot: parseInt(slotRaw, 10), invalidError: null };
    })
    .filter(function (item) {
      if (/[^\x20-\x7E]/.test(item.token)) return false;
      if (!/^pgnfw_[A-Za-z0-9_-]+$/.test(item.token) && !item.invalidError) {
        item.invalidError = "token 含非法字符";
      }
      return true;
    });
}

// WiFi 有 ssid 视为非蜂窝；否则若有蜂窝载波/制式则视为蜂窝（仅用于 📶 标记）
function onCellular(ctx) {
  try {
    const d = ctx.device || {};
    const onWifi = !!(d.wifi && d.wifi.ssid);
    const hasCell = !!(d.cellular && (d.cellular.carrier || d.cellular.radio));
    return !onWifi && hasCell;
  } catch (e) {
    return false;
  }
}

function readHistory(ctx, key) {
  let h;
  try {
    h = ctx.storage.getJSON(key) || [];
  } catch (e) {
    h = [];
  }
  if (!Array.isArray(h)) h = [];
  const cutoff = Date.now() - HIST_WINDOW_MS;
  return h.filter(function (e) {
    return e && e.ts > cutoff;
  });
}

function sleep(ms) {
  return new Promise(function (resolve) {
    setTimeout(resolve, ms);
  });
}

// po0 API 偶发瞬时异常：返回裸 400（body 仅 "Error"）/ 5xx，几秒后同一
// token 即成功。请求幂等，重试安全。规范 JSON 错误（如 token 无效）不重试。
const HTTP_RETRY = 3;
const HTTP_RETRY_DELAY_MS = 1500;

function isRetryableServerError(status, text) {
  if (!status) return false;
  if (status === 429) return false; // 触发服务端限流，立即重试会加重限流
  if (status >= 500) return true;
  if (status >= 200 && status < 300) return false;
  if (status === 403) return false; // 槽位冲突，重试无意义
  try {
    JSON.parse(text);
    return false; // 规范 JSON 错误 = 确定性失败
  } catch (e) {
    return true; // 非 JSON body（如裸 "Error"）= 服务端瞬时异常
  }
}

// ⚠️ Egern 的 ctx.http 在非 2xx 响应时会直接 throw（如
// "HTTP error! status: 403, body: ..."），不会把 resp 交回来。
// 必须从 error message 里把 status/body 解析出来，走统一处理，
// 否则 403 槽位冲突分支永远走不到，只会弹裸的 HTTP error。
async function httpRequestOnce(ctx, method, url) {
  let text = "";
  let status = 0;
  try {
    const reqOpts = {
      headers: { "Content-Type": "application/json" },
      timeout: 15000,
    };
    let resp;
    if (method === "POST") {
      reqOpts.body = "";
      resp = await ctx.http.post(url, reqOpts);
    } else if (typeof ctx.http.get === "function") {
      resp = await ctx.http.get(url, reqOpts);
    } else {
      // 极少数旧测试桩仅实现 ctx.http.post 时，直接回退为 POST
      return { unsupportedGet: true };
    }
    status = resp.status;
    try {
      text = await resp.text();
    } catch (e) {}
  } catch (e) {
    const msg = String((e && e.message) || e);
    const m = msg.match(/status:\s*(\d{3})(?:\s*,\s*body:\s*([\s\S]*))?/i);
    if (m) {
      status = parseInt(m[1], 10);
      text = m[2] !== undefined ? m[2] : "";
    } else {
      // 真网络层失败（超时/握手失败/被拦截），没有 HTTP status
      return { netError: msg || "网络请求失败（超时 / 握手失败 / 被拦截）" };
    }
  }
  return { status: status, text: text };
}

async function apiFetch(ctx, base, method, token, slot) {
  let url = base + encodeURIComponent(token);
  if (method === "POST") {
    url += "/add";
    if (slot !== null && slot !== undefined && slot !== "") {
      url += "?slot=" + encodeURIComponent(slot);
    }
  }
  let r = null;
  let exhausted = false;
  for (let attempt = 1; attempt <= HTTP_RETRY; attempt++) {
    r = await httpRequestOnce(ctx, method, url);
    if (r.unsupportedGet) return r;
    if (!r.netError && !isRetryableServerError(r.status, r.text)) break;
    if (attempt < HTTP_RETRY) await sleep(HTTP_RETRY_DELAY_MS * attempt);
    else exhausted = true;
  }
  if (r.netError) return { error: r.netError + "（已重试 " + HTTP_RETRY + " 次）" };
  const status = r.status;
  const text = r.text;
  let data = null;
  try {
    data = JSON.parse(text);
  } catch (e) {}
  // 带槽位写入且本机 IP 已占用别的槽位 → 服务端 403 冲突，需去 UI 删旧槽位
  if (status === 403) {
    return {
      error: "槽位冲突：本机 IP 已在其它槽位，请先去 UI 删除",
      conflict: true,
      currentIp: data && data.currentIp,
    };
  }
  let errStatus = status && (status < 200 || status >= 300) ? status : 0;
  if (!errStatus && data && typeof data.code === "number" && data.code >= 400) {
    errStatus = data.code;
  }
  if (errStatus) {
    const msg =
      (data && (data.message || data.error)) ||
      String(text || "").trim().slice(0, 80) ||
      "请求被拒绝";
    const retrySuffix = exhausted ? "（已重试 " + HTTP_RETRY + " 次）" : "";
    return { error: "HTTP " + errStatus + ": " + msg + retrySuffix, status: errStatus };
  }
  if (!data || typeof data !== "object") {
    return { error: "响应异常: " + String(text).slice(0, 80) };
  }
  // 服务端按 C 段（/24）加白，whitelist 与 currentIp 都可能是 x.x.x.0/24
  // whitelist 元素为 {ip, slot} 对象：记下 ip→slot 再摊平成 IP 数组
  const raw = Array.isArray(data.whitelist) ? data.whitelist : [];
  data.slotOf = {};
  raw.forEach(function (e) {
    if (e && typeof e === "object" && e.slot !== null && e.slot !== undefined) {
      data.slotOf[e.ip] = e.slot;
    }
  });
  data.whitelist = raw.map(function (e) {
    return e && typeof e === "object" ? e.ip : e;
  });
  let matchedIp = null;
  for (let i = 0; i < data.whitelist.length; i++) {
    if (sameC24(data.whitelist[i], data.currentIp)) {
      matchedIp = data.whitelist[i];
      break;
    }
  }
  const hasSlotReq = slot !== null && slot !== undefined && slot !== "";
  const slotMatched =
    !hasSlotReq ||
    (matchedIp !== null &&
      data.slotOf[matchedIp] !== undefined &&
      String(data.slotOf[matchedIp]) === String(slot));
  data.inList = matchedIp !== null;
  data.applied = data.enabled === true && matchedIp !== null && slotMatched;
  return data;
}

// 任一侧为 /24 段时按前三段比较，两侧均为精确 IP 时要求全等
function sameC24(a, b) {
  if (!a || !b) return false;
  a = String(a);
  b = String(b);
  if (a === b) return true;
  if (a.slice(-3) !== "/24" && b.slice(-3) !== "/24") return false;
  const pa = a.replace("/24", "").split(".");
  const pb = b.replace("/24", "").split(".");
  return (
    pa.length === 4 && pb.length === 4 && pa[0] === pb[0] && pa[1] === pb[1] && pa[2] === pb[2]
  );
}

function ipAlreadySeen(seenIps, ip) {
  for (let i = 0; i < seenIps.length; i++) {
    if (sameC24(seenIps[i], ip)) return true;
  }
  return false;
}

async function ensureOnBase(ctx, base, token, slot, seenAppliedIps) {
  const st = await apiFetch(ctx, base, "GET", token, slot);
  if (st.unsupportedGet) {
    return apiFetch(ctx, base, "POST", token, slot);
  }
  if (st.error || st.enabled === false) return st;
  if (st.currentIp && ipAlreadySeen(seenAppliedIps, st.currentIp)) {
    st.applied = true;
    st.skippedDup = true;
    return st;
  }
  if (st.applied) return st;
  return apiFetch(ctx, base, "POST", token, slot);
}

async function ensure(ctx, item, index, cellular) {
  const kvState = STORE_PREFIX + index;
  const kvHist = STORE_PREFIX + "hist_" + index;
  if (item.invalidError) {
    return { kvState: kvState, kvHist: kvHist, slot: item.slot, st: { error: item.invalidError } };
  }

  const hasSlot = item.slot !== null && item.slot !== undefined && item.slot !== "";
  const seenAppliedIps = [];
  const currentIps = [];
  let lastGood = null;
  const errors = [];
  let allApplied = true;
  let disabledResp = null;

  for (let b = 0; b < API_BASES.length; b++) {
    if (hasSlot && (lastGood || disabledResp)) break;
    if (hasSlot && errors.length && errors[errors.length - 1].conflict) break;
    const st = await ensureOnBase(ctx, API_BASES[b], item.token, item.slot, seenAppliedIps);
    if (st.error) {
      errors.push(st);
      // token 无效(400) 或 共享后端限流(429) 时无需再打第二个入口
      if (st.status === 400 || st.status === 429) break;
      continue;
    }
    if (st.enabled === false) {
      disabledResp = st;
      break;
    }
    lastGood = st;
    if (st.currentIp && !ipAlreadySeen(currentIps, st.currentIp)) {
      currentIps.push(st.currentIp);
    }
    if (st.applied) {
      if (st.currentIp && !ipAlreadySeen(seenAppliedIps, st.currentIp)) {
        seenAppliedIps.push(st.currentIp);
      }
    } else {
      allApplied = false;
    }
  }

  if (disabledResp) {
    return { kvState: kvState, kvHist: kvHist, slot: item.slot, st: disabledResp };
  }
  if (!lastGood) {
    return {
      kvState: kvState,
      kvHist: kvHist,
      slot: item.slot,
      st: errors[0] || { error: "所有入口均请求失败" },
    };
  }

  const st = lastGood;
  st.currentIps = currentIps.length ? currentIps : st.currentIp ? [st.currentIp] : [];
  st.currentIp = st.currentIps.join(" + ");
  st.applied = allApplied && st.currentIps.length > 0;
  if (errors.length && !hasSlot) {
    const hasRateOrHardErr = errors.some(function (e) {
      return e.status === 429 || e.conflict;
    });
    if (hasRateOrHardErr) {
      st.partialError = errors[0].error;
      st.applied = false;
    }
  }

  if (st.applied) {
    const hist = readHistory(ctx, kvHist);
    let changedHist = false;
    for (let i = 0; i < st.currentIps.length; i++) {
      const ip = st.currentIps[i];
      const last = hist.length ? hist[hist.length - 1] : null;
      if (!last || !sameC24(last.ip, ip)) {
        hist.push({ ip: ip, src: cellular ? "cell" : "fixed", ts: Date.now() });
        changedHist = true;
      }
    }
    if (changedHist) {
      try {
        ctx.storage.setJSON(kvHist, hist.slice(-10));
      } catch (e) {}
    }
  }
  return { kvState: kvState, kvHist: kvHist, slot: item.slot, st: st };
}

function isCellIpInHistory(hist, ip) {
  for (let i = 0; i < hist.length; i++) {
    if (hist[i].src === "cell" && sameC24(hist[i].ip, ip)) return true;
  }
  return false;
}

// 每 token 一行：不含 token，只含白名单/坑位信息；钉住的槽位标 📌，蜂窝加的 IP 标 📶，当前出口标 ←
function describe(ctx, index, c) {
  const st = c.st;
  const pin = c.slot !== null && c.slot !== undefined && c.slot !== "" ? " 📌" + c.slot : "";
  const head = "#" + (index + 1) + pin + " ";
  if (st.error) return head + "❌ " + st.error;
  if (st.enabled === false) return head + "⚠️ 防火墙未启用";
  const limit = st.limit || 5;
  const list = Array.isArray(st.whitelist) ? st.whitelist : [];
  if (st.partialError) return head + "⚠️ 部分入口失败：" + st.partialError;
  if (!st.applied) return head + "❌ 加白未生效 " + list.length + "/" + limit;

  const hist = readHistory(ctx, c.kvHist);
  const slotOf = st.slotOf || {};
  const curIps = Array.isArray(st.currentIps) && st.currentIps.length ? st.currentIps : [st.currentIp];
  const ips = list
    .map(function (ip) {
      const slotTag = slotOf[ip] !== undefined ? " 📌" + slotOf[ip] : "";
      const cellTag = isCellIpInHistory(hist, ip) ? " 📶" : "";
      const isCur = curIps.some(function (x) {
        return sameC24(ip, x);
      });
      return ip + slotTag + cellTag + (isCur ? " ←" : "");
    })
    .join("\n    ");
  return head + "✅ " + list.length + "/" + limit + "\n    " + ips;
}

export default async function (ctx) {
  try {
    const tokens = parseTokens(ctx.env && ctx.env.tokens);
    if (tokens.length === 0) {
      ctx.notify({
        title: "po0 防火墙加白",
        subtitle: "未配置 token",
        body: "模块参数 tokens 填入 pgnfw_ token，多个用英文逗号分割",
      });
      return;
    }

    const cellular = onCellular(ctx);
    const results = await Promise.all(
      tokens.map(function (t, i) {
        return ensure(ctx, t, i, cellular);
      })
    );

    let okCount = 0;
    let exitIp = "?";
    let changed = false;
    const lines = [];
    for (let i = 0; i < results.length; i++) {
      const st = results[i].st;
      if (st.applied) okCount++;
      if (st.currentIp) exitIp = st.currentIp;
      lines.push(describe(ctx, i, results[i]));

      const slotKey =
        results[i].slot !== null && results[i].slot !== undefined ? String(results[i].slot) : "-";
      const state = (st.currentIp || "?") + "|" + (st.applied ? "1" : "0") + "|" + slotKey;
      try {
        if (ctx.storage.get(results[i].kvState) !== state) {
          ctx.storage.set(results[i].kvState, state);
          changed = true;
        }
      } catch (e) {
        changed = true;
      }
    }

    const allOk = okCount === results.length;
    const title =
      "po0 加白 " + okCount + "/" + results.length + " · 出口 " + exitIp + (cellular ? " 📶" : "");
    // 成功态仅在出口 IP / 加白状态 / 槽位变化时通知；失败或未生效每次必弹，防止错误被静默吞掉
    if (changed || !allOk) {
      ctx.notify({ title: "po0 防火墙加白", subtitle: title, body: lines.join("\n") });
    }
  } catch (e) {
    const msg = String((e && e.message) || e);
    ctx.notify({ title: "po0 防火墙加白", subtitle: "脚本异常", body: msg });
  }
}
