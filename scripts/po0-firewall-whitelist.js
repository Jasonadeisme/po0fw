/*
 * po0 防火墙自动加白
 * 兼容：Surge / Stash / Shadowrocket / Loon / Quantumult X
 * （Egern 运行模型不同，用独立的 egern/po0-firewall-whitelist.js）
 *
 * 策略（双官方入口 + 先只读 GET 查状态，未加白再 POST /add）：
 * - 同时探测两个官方国内入口（124.221.69.228 + 43.142.1.200）：
 *   · 在校园网/公司多出口策略路由下，两条官方入口可能分别命中不同公网出口，
 *     普通加白（不带 @slot）会对发现的不同出口 C 段（/24）分别补白；
 *   · 单出口网络下两个入口看到同一 /24，第二个入口自动跳过，零冗余写入；
 *   · 固定槽位（token@N）只允许钉 1 个 C 段，因此优先用主入口（124.221.69.228），
 *     主入口不可达时自动故障转移到备用入口（43.142.1.200）。
 * - 先发只读 GET /api/firewall/<token> 检查当前出口是否已在白名单（及槽位是否匹配），
 *   仅当不在白名单或槽位不匹配时才发 POST /api/firewall/<token>/add[?slot=N]，
 *   避免多端 10 分钟定时轮询触发服务端 HTTP 429 写入限流。
 * - 加白粒度为 C 段（/24），脚本用 sameC24() 兼容精确 IP 与 /24 段混杂格式。
 * - 蜂窝（主接口 pdp_ip*）写入的 IP 仅做 📶 标记，便于面板识别。
 *
 * token 来源（优先级从高到低）：
 * 1. argument: tokens=<pgnfw_xxx>[@槽位],<pgnfw_yyy>（Surge/Loon/Stash/SR 模块参数）
 * 2. 持久化存储 key "po0fw_tokens"（Quantumult X 等不支持参数的客户端，
 *    可用 BoxJs 或一次性脚本写入）
 * 3. 下面的 INLINE_TOKENS 常量（自己维护脚本副本时直接填这里）
 */

var INLINE_TOKENS = "";

var API_BASES = [
  "https://124.221.69.228/api/firewall/",
  "https://43.142.1.200/api/firewall/",
];
var STORE_PREFIX = "po0_fw_";
var TOKENS_KEY = "po0fw_tokens";
var HIST_WINDOW_MS = 24 * 3600 * 1000; // 📶 标记的记账窗口

/* ---------- 环境兼容层 ---------- */

var isQX = typeof $task !== "undefined";
var isSurgeLike = typeof $httpClient !== "undefined"; // Surge/Stash/Shadowrocket/Loon

// 客户端细分：各家注入的标识不同，Loon 有全局 $loon，
// Surge 系则在 $environment 里带 surge-version / shadowrocket-version 等字段。
var envInfo = "";
try {
  if (typeof $environment !== "undefined" && $environment) {
    envInfo = JSON.stringify($environment).toLowerCase();
  }
} catch (e) {}

var isLoon = typeof $loon !== "undefined" || envInfo.indexOf("loon") >= 0;
var isSurgeFamily =
  envInfo.indexOf("surge-version") >= 0 ||
  envInfo.indexOf("shadowrocket") >= 0 ||
  envInfo.indexOf("stash") >= 0;

// ⚠️ timeout 单位在不同客户端不一致：
//   Surge / Shadowrocket / Stash → 秒
//   Loon / Quantumult X          → 毫秒
// 写死 15 会让 Loon 只等 15 毫秒 → 必然超时 → 回调 error=null → 通知里显示 "(null)"。
// 无法判定时干脆不传 timeout，交给模块声明的 timeout=60 兜底，避免再踩单位坑。
var REQUEST_TIMEOUT = null;
if (isLoon || isQX) REQUEST_TIMEOUT = 15000;
else if (isSurgeFamily) REQUEST_TIMEOUT = 15;

function storeRead(key) {
  try {
    if (isQX) return $prefs.valueForKey(key);
    if (typeof $persistentStore !== "undefined") return $persistentStore.read(key);
  } catch (e) {}
  return null;
}

function storeWrite(value, key) {
  try {
    if (isQX) return $prefs.setValueForKey(value, key);
    if (typeof $persistentStore !== "undefined") return $persistentStore.write(value, key);
  } catch (e) {}
  return false;
}

function notify(title, subtitle, body) {
  try {
    if (isQX) $notify(title, subtitle, body);
    else if (typeof $notification !== "undefined") $notification.post(title, subtitle, body);
  } catch (e) {}
}

function safeDecodeURIComponent(s) {
  try {
    return decodeURIComponent(s);
  } catch (e) {
    return s;
  }
}

// 各客户端失败时回传的 error 五花八门：Loon 在网络瞬断 / TLS 握手失败时
// 直接回调 error=null，裸 String(null) 只会得到毫无信息量的 "null"。
function describeHttpError(error) {
  var text;
  if (error === null || error === undefined) text = "";
  else if (typeof error === "object")
    text = String(error.message || error.error || error.description || "");
  else text = String(error);
  text = text.replace(/^\s+|\s+$/g, "");
  if (text === "" || text === "null" || text === "undefined" || text === "{}") {
    return "网络请求失败（超时 / 握手失败 / 被拦截）";
  }
  return text;
}

function httpRequestOnce(method, opts) {
  return new Promise(function (resolve) {
    if (isQX) {
      opts.method = method;
      $task.fetch(opts).then(
        function (resp) {
          resolve({ body: resp.body, status: resp.statusCode });
        },
        function (err) {
          resolve({ error: describeHttpError((err && err.error) || err) });
        }
      );
    } else if (isSurgeLike) {
      // 注意：不能把 $httpClient.post 解引用成局部变量再调用 —— Shadowrocket 的
      // $httpClient 是 ObjC 桥接对象，脱离对象调用会抛
      // "self type check failed for Objective-C instance method"。必须直调。
      var cb = function (error, response, body) {
        if (error) resolve({ error: describeHttpError(error) });
        else resolve({ body: body, status: response && (response.status || response.statusCode) });
      };
      if (method === "POST") $httpClient.post(opts, cb);
      else $httpClient.get(opts, cb);
    } else {
      resolve({ error: "unsupported client" });
    }
  });
}

function delay(ms) {
  return new Promise(function (resolve) {
    if (typeof setTimeout === "function") setTimeout(resolve, ms);
    else resolve();
  });
}

// 移动网络下单次请求失败很常见（cron 触发时链路刚唤醒 / 切网瞬间）。
// 服务端对重复 IP 幂等，重试 POST /add 不会重复占坑或推进淘汰队列，因此可安全重试。
var HTTP_RETRY = 3;
var HTTP_RETRY_DELAY_MS = 1500;

// 服务端瞬时异常也值得重试：po0 API 偶发返回裸 400（body 仅 "Error"）/ 5xx，
// 几秒后同一 token 即成功。规范 JSON 错误（如 token 无效 {"code":400,...}）不重试。
function isRetryableServerError(r) {
  if (!r || !r.status) return false;
  if (r.status === 429) return false; // 触发服务端限流，立即重试会加重限流
  if (r.status >= 500) return true;
  if (r.status >= 200 && r.status < 300) return false;
  if (r.status === 403) return false; // 槽位冲突，重试无意义
  try {
    JSON.parse(r.body);
    return false; // 规范 JSON 错误 = 确定性失败，不重试
  } catch (e) {
    return true; // 非 JSON body（如裸 "Error"）= 服务端瞬时异常
  }
}

function httpRequest(method, opts, attempt) {
  attempt = attempt || 1;
  return httpRequestOnce(method, opts).then(function (r) {
    if (!r.error && !isRetryableServerError(r)) return r;
    if (attempt >= HTTP_RETRY) {
      if (r.error) r.error = r.error + "（已重试 " + HTTP_RETRY + " 次）";
      else r.retried = HTTP_RETRY;
      return r;
    }
    return delay(HTTP_RETRY_DELAY_MS * attempt).then(function () {
      return httpRequest(method, opts, attempt + 1);
    });
  });
}

function getArgumentTokens() {
  if (typeof $argument === "undefined" || $argument === null) return "";
  // Loon 插件 argument=[{tokens}] 会注入对象形态
  if (typeof $argument === "object") return String($argument.tokens || "");
  if (typeof $argument === "string") {
    var arg = $argument.replace(/^\s+|\s+$/g, "");
    if (!arg) return "";
    // Shadowrocket 等客户端可能把配置里的外层引号原样传入，先剥掉
    if (/^["'].*["']$/.test(arg)) arg = arg.slice(1, -1).replace(/^\s+|\s+$/g, "");
    // Loon 也可能注入 JSON 字符串
    if (arg.charAt(0) === "{") {
      try {
        return String(JSON.parse(arg).tokens || "");
      } catch (e) {}
    }
    // Surge/Stash 风格 tokens=xxx&...
    var pairs = arg.split("&");
    for (var i = 0; i < pairs.length; i++) {
      var idx = pairs[i].indexOf("=");
      if (idx > 0 && pairs[i].slice(0, idx).replace(/^\s+|\s+$/g, "") === "tokens") {
        return safeDecodeURIComponent(pairs[i].slice(idx + 1).replace(/^\s+|\s+$/g, ""));
      }
    }
    // 直接把整串当 token 填的兜底（如 Loon argument="pgnfw_..."）
    if (arg.indexOf("pgnfw_") === 0) return arg;
  }
  return "";
}

function parseTokenEntries(raw) {
  return String(raw || "")
    .split(/[,，|;、\s]+/)
    .map(function (s) {
      return s.replace(/^\s+|\s+$/g, "");
    })
    .filter(function (s) {
      return s.indexOf("pgnfw_") === 0;
    })
    .map(function (s) {
      var at = s.indexOf("@");
      if (at === -1) return { token: s, slot: null, invalidError: null };
      var tok = s.slice(0, at);
      var slotRaw = s.slice(at + 1);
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
      // 排除未替换的中文占位符（如 "pgnfw_你的token"）
      if (/[^\x20-\x7E]/.test(item.token)) return false;
      if (!/^pgnfw_[A-Za-z0-9_-]+$/.test(item.token) && !item.invalidError) {
        item.invalidError = "token 含非法字符";
      }
      return true;
    });
}

function onCellular() {
  try {
    var iface =
      ($network.v4 && $network.v4.primaryInterface) ||
      ($network.v6 && $network.v6.primaryInterface) ||
      "";
    return iface.indexOf("pdp_ip") === 0;
  } catch (e) {
    return false; // 客户端不支持 $network 时按非蜂窝处理
  }
}

function finish(title, content, allOk) {
  if (isQX) {
    $done();
    return;
  }
  $done({
    title: title,
    content: content,
    icon: allOk ? "checkmark.shield" : "exclamationmark.shield",
    "icon-color": allOk ? "#34C759" : "#FF3B30",
  });
}

/* ---------- 业务逻辑 ---------- */

// 服务端按 C 段（/24）加白，条目可能是精确 IP 或 x.x.x.0/24。
// 任一侧为 /24 段时按前三段比较，两侧均为精确 IP 时要求全等。
function sameC24(a, b) {
  if (!a || !b) return false;
  a = String(a);
  b = String(b);
  if (a === b) return true;
  if (a.slice(-3) !== "/24" && b.slice(-3) !== "/24") return false;
  var pa = a.replace("/24", "").split(".");
  var pb = b.replace("/24", "").split(".");
  return (
    pa.length === 4 && pb.length === 4 && pa[0] === pb[0] && pa[1] === pb[1] && pa[2] === pb[2]
  );
}

function readHistory(key) {
  try {
    var h = JSON.parse(storeRead(key) || "[]");
    if (!Array.isArray(h)) return [];
    var cutoff = Date.now() - HIST_WINDOW_MS;
    return h.filter(function (e) {
      return e && e.ts > cutoff;
    });
  } catch (e) {
    return [];
  }
}

function parseApiResponse(r, expectedSlot) {
  if (r.error) return { error: r.error };
  var data = null;
  try {
    data = JSON.parse(r.body);
  } catch (e) {}
  // 带槽位写入且本机 IP 已占用别的槽位 → 服务端 403 冲突，需去 UI 删旧槽位
  if (r.status === 403) {
    return {
      error: "槽位冲突：本机 IP 已在其它槽位，请先去 UI 删除",
      conflict: true,
      currentIp: data && data.currentIp,
    };
  }
  var errStatus = r.status && (r.status < 200 || r.status >= 300) ? r.status : 0;
  if (!errStatus && data && typeof data.code === "number" && data.code >= 400) {
    errStatus = data.code;
  }
  if (errStatus) {
    var msg =
      (data && (data.message || data.error)) ||
      String(r.body || "").replace(/^\s+|\s+$/g, "").slice(0, 80) ||
      "请求被拒绝";
    var retrySuffix = r.retried ? "（已重试 " + r.retried + " 次）" : "";
    return { error: "HTTP " + errStatus + ": " + msg + retrySuffix, status: errStatus };
  }
  if (!data || typeof data !== "object") {
    return { error: "响应异常: " + String(r.body).slice(0, 80) };
  }
  // whitelist 元素为 {ip, slot} 对象（旧版曾是纯 IP 字符串）：记下 ip→slot 再摊平成 IP 数组
  var raw = Array.isArray(data.whitelist) ? data.whitelist : [];
  data.slotOf = {};
  raw.forEach(function (e) {
    if (e && typeof e === "object" && e.slot !== null && e.slot !== undefined) {
      data.slotOf[e.ip] = e.slot;
    }
  });
  data.whitelist = raw.map(function (e) {
    return e && typeof e === "object" ? e.ip : e;
  });
  var matchedIp = null;
  for (var i = 0; i < data.whitelist.length; i++) {
    if (sameC24(data.whitelist[i], data.currentIp)) {
      matchedIp = data.whitelist[i];
      break;
    }
  }
  var hasSlotReq = expectedSlot !== null && expectedSlot !== undefined && expectedSlot !== "";
  var slotMatched =
    !hasSlotReq ||
    (matchedIp !== null &&
      data.slotOf[matchedIp] !== undefined &&
      String(data.slotOf[matchedIp]) === String(expectedSlot));
  data.inList = matchedIp !== null;
  data.applied = data.enabled === true && matchedIp !== null && slotMatched;
  return data;
}

function apiFetch(base, method, token, slot) {
  var url = base + encodeURIComponent(token);
  if (method === "POST") {
    url += "/add";
    if (slot !== null && slot !== undefined && slot !== "") {
      url += "?slot=" + encodeURIComponent(slot);
    }
  }
  var opts = {
    url: url,
    headers: { "Content-Type": "application/json" },
  };
  if (method === "POST") opts.body = "";
  if (REQUEST_TIMEOUT !== null) opts.timeout = REQUEST_TIMEOUT;

  return httpRequest(method, opts).then(function (r) {
    return parseApiResponse(r, slot);
  });
}

function ipAlreadySeen(seenIps, ip) {
  for (var i = 0; i < seenIps.length; i++) {
    if (sameC24(seenIps[i], ip)) return true;
  }
  return false;
}

// 单个入口：先只读 GET 查状态，已在白名单（且槽位匹配）则零写入直接返回，否则 POST /add
function ensureOnBase(base, token, slot, seenAppliedIps) {
  return apiFetch(base, "GET", token, slot).then(function (st) {
    if (st.error) return st;
    if (st.enabled === false) return st;
    if (st.currentIp && ipAlreadySeen(seenAppliedIps, st.currentIp)) {
      st.applied = true;
      st.skippedDup = true;
      return st;
    }
    if (st.applied) return st;
    return apiFetch(base, "POST", token, slot);
  });
}

function ensureWhitelisted(item, index) {
  var kvState = STORE_PREFIX + index;
  var kvHist = STORE_PREFIX + "hist_" + index;
  var cellular = onCellular();
  var ctx = { kvState: kvState, kvHist: kvHist, slot: item.slot };

  if (item.invalidError) {
    ctx.st = { error: item.invalidError };
    return Promise.resolve(ctx);
  }

  var hasSlot = item.slot !== null && item.slot !== undefined && item.slot !== "";
  var seenAppliedIps = [];
  var currentIps = [];
  var lastGood = null;
  var errors = [];
  var allApplied = true;
  var disabledResp = null;

  var chain = Promise.resolve();
  var abortAll = false;
  API_BASES.forEach(function (base) {
    chain = chain.then(function () {
      if (abortAll) return;
      // 固定槽位（@N）只能钉 1 个 C 段：主入口一旦成功或确定性失败（403/disabled）即停止，
      // 仅在主入口网络/瞬时异常时才故障转移到备用入口
      if (hasSlot && (lastGood || disabledResp)) return;
      if (hasSlot && errors.length && errors[errors.length - 1].conflict) return;

      return ensureOnBase(base, item.token, item.slot, seenAppliedIps).then(function (st) {
        if (st.error) {
          errors.push(st);
          // token 无效(400) 或 共享后端限流(429) 时无需再打第二个入口
          if (st.status === 400 || st.status === 429) abortAll = true;
          return;
        }
        if (st.enabled === false) {
          disabledResp = st;
          return;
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
      });
    });
  });

  return chain.then(function () {
    if (disabledResp) {
      ctx.st = disabledResp;
      return ctx;
    }
    if (!lastGood) {
      ctx.st = errors[0] || { error: "所有入口均请求失败" };
      return ctx;
    }
    // 任一入口出现确定性错误（如 429/403）且并非全部出口都已成功时，暴露错误；
    // 单入口偶发网络波动但另一入口已拿到有效状态时，保留成功态
    var st = lastGood;
    st.currentIps = currentIps.length ? currentIps : st.currentIp ? [st.currentIp] : [];
    st.currentIp = st.currentIps.join(" + ");
    st.applied = allApplied && st.currentIps.length > 0;
    if (errors.length && !hasSlot) {
      // 若第二入口因 429/网络失败未完成补白，提示部分失败以便感知
      var hasRateOrHardErr = errors.some(function (e) {
        return e.status === 429 || e.conflict;
      });
      if (hasRateOrHardErr) {
        st.partialError = errors[0].error;
        st.applied = false;
      }
    }

    if (st.applied) {
      var hist = readHistory(kvHist);
      var changedHist = false;
      for (var i = 0; i < st.currentIps.length; i++) {
        var ip = st.currentIps[i];
        var last = hist.length ? hist[hist.length - 1] : null;
        if (!last || !sameC24(last.ip, ip)) {
          hist.push({ ip: ip, src: cellular ? "cell" : "fixed", ts: Date.now() });
          changedHist = true;
        }
      }
      if (changedHist) storeWrite(JSON.stringify(hist.slice(-10)), kvHist);
    }
    ctx.st = st;
    return ctx;
  });
}

function isCellIpInHistory(hist, ip) {
  for (var i = 0; i < hist.length; i++) {
    if (hist[i].src === "cell" && sameC24(hist[i].ip, ip)) return true;
  }
  return false;
}

// 每 token 一行：不含 token，只含白名单/坑位信息；蜂窝加的 IP 标 📶，当前出口（含双出口）标 ←
function describe(index, ctx) {
  var st = ctx.st;
  var pin = ctx.slot !== null && ctx.slot !== undefined && ctx.slot !== "" ? " 📌" + ctx.slot : "";
  var head = "#" + (index + 1) + pin + " ";
  if (st.error) return head + "❌ " + st.error;
  if (st.enabled === false) return head + "⚠️ 防火墙未启用";
  var limit = st.limit || 5;
  var list = Array.isArray(st.whitelist) ? st.whitelist : [];
  if (st.partialError) return head + "⚠️ 部分入口失败：" + st.partialError;
  if (!st.applied) return head + "❌ 加白未生效 " + list.length + "/" + limit;

  var hist = readHistory(ctx.kvHist);
  var slotOf = st.slotOf || {};
  var curIps = Array.isArray(st.currentIps) && st.currentIps.length ? st.currentIps : [st.currentIp];
  var ips = list
    .map(function (ip) {
      var slotTag = slotOf[ip] !== undefined ? " 📌" + slotOf[ip] : "";
      var cellTag = isCellIpInHistory(hist, ip) ? " 📶" : "";
      var isCur = curIps.some(function (c) {
        return sameC24(ip, c);
      });
      return ip + slotTag + cellTag + (isCur ? " ←" : "");
    })
    .join("\n    ");
  return head + "✅ " + list.length + "/" + limit + "\n    " + ips;
}

(function main() {
  try {
    var tokens = parseTokenEntries(getArgumentTokens() || storeRead(TOKENS_KEY) || INLINE_TOKENS || "");

    if (tokens.length === 0) {
      notify(
        "po0 防火墙加白",
        "未配置 token",
        "模块参数 tokens / 存储 key po0fw_tokens / 脚本内 INLINE_TOKENS 三选一填入 pgnfw_ token"
      );
      finish("po0 加白：未配置 token", "请填入 pgnfw_ token，多个用 , 或 | 分割", false);
      return;
    }

    Promise.all(
      tokens.map(function (t, i) {
        return ensureWhitelisted(t, i);
      })
    )
      .then(function (results) {
        var okCount = 0;
        var exitIp = "?";
        var lines = [];
        var changed = false;

        for (var i = 0; i < results.length; i++) {
          var st = results[i].st;
          if (st.applied) okCount++;
          if (st.currentIp) exitIp = st.currentIp;
          lines.push(describe(i, results[i]));

          var slotKey =
            results[i].slot !== null && results[i].slot !== undefined ? String(results[i].slot) : "-";
          var state = (st.currentIp || "?") + "|" + (st.applied ? "1" : "0") + "|" + slotKey;
          if (storeRead(results[i].kvState) !== state) {
            storeWrite(state, results[i].kvState);
            changed = true;
          }
        }

        var allOk = okCount === results.length;
        var title =
          "po0 加白 " +
          okCount +
          "/" +
          results.length +
          " · 出口 " +
          exitIp +
          (onCellular() ? " 📶" : "");
        var content = lines.join("\n");

        // 成功态仅在出口 IP / 加白状态 / 槽位变化时通知；失败/未生效必须每次弹，
        // 否则持久化状态相同（都是失败）时 changed=false 会把错误静默吞掉。
        if (changed || !allOk) {
          notify("po0 防火墙加白", title, content);
        }
        finish(title, content, allOk);
      })
      .catch(function (e) {
        var msg = String(e && e.message ? e.message : e);
        notify("po0 防火墙加白", "脚本异常", msg);
        finish("po0 加白：脚本异常", msg, false);
      });
  } catch (e) {
    var msg = String(e && e.message ? e.message : e);
    notify("po0 防火墙加白", "脚本异常", msg);
    finish("po0 加白：脚本异常", msg, false);
  }
})();
