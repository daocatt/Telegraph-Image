# 安全修复与优化方案 (Security Fix Plan)

## 1. 漏洞修复 (Vulnerability Fixes)

### 1.1 修复 Referer 绕过漏洞 (Functions/file/[id].js)
**状态**： ✅ 已修复
**问题描述**：当前代码允许只要请求头 `Referer` 包含 `/admin` 即可绕过所有黑白名单检查直接查看图片。由于 `Referer` 极易伪造，这会导致封禁功能失效。
**修复方案**：删除该判断逻辑。后台管理员应通过通过鉴权的 API 获取图片信息，而非依赖前端直接访问原图时的特殊通道。

**修改文件**: `functions/file/[id].js`
**操作**：删除第 40-43 行代码。

```javascript
// [DELETE THIS SECTION]
const isAdmin = request.headers.get('Referer')?.includes(`${url.origin}/admin`);
if (isAdmin) {
    return response;
}
```

### 1.2 修复后台默认开放漏洞 (Functions/api/manage/_middleware.js)
**状态**： ✅ 已修复
**问题描述**：当未设置环境变量 `BASIC_USER` 时，中间件默认允许请求通过（`return context.next()`）。这意味着如果用户忘记设置密码，后台将对公网完全开放。
**修复方案**：修改为“默认拒绝”策略。如果未配置密码，直接返回 403 禁止访问或 500 错误提示配置。

**修改文件**: `functions/api/manage/_middleware.js`
**操作**：修改第 79-80 行逻辑。

```javascript
/* 
  原代码:
  if(typeof context.env.BASIC_USER == "undefined" || ...){
      return context.next(); 
  }
*/

// 修改后建议:
if(typeof context.env.BASIC_USER == "undefined" || context.env.BASIC_USER == null || context.env.BASIC_USER == ""){
    return new Response('Admin credentials (BASIC_USER) are not set. Please configure them in Cloudflare Pages settings.', { status: 500 });
}
```

### 1.3 修复白名单路径缺少安全头 (Functions/file/[id].js)
**状态**： ✅ 已修复（代码审计发现）
**问题描述**：XSS 安全头（`X-Content-Type-Options`、`Content-Disposition`）仅加在了最终的正常返回路径，**白名单命中时直接 `return response`** 会跳过安全头，使恶意文件可通过手动加白名单绕过 XSS 防护。
**修复方案**：将安全头逻辑提取为 `safeResponse()` 辅助函数，所有返回图片内容的路径统一调用，包括白名单路径。

```javascript
// 修复后：白名单路径同样经过安全头处理
if (metadata.ListType === "White") {
    return safeResponse(response); // 原来是 return response;
}

function safeResponse(response) {
    const newHeaders = new Headers(response.headers);
    newHeaders.set('X-Content-Type-Options', 'nosniff');
    const contentType = newHeaders.get('Content-Type');
    if (!contentType || (!contentType.startsWith('image/') && !contentType.startsWith('video/') && !contentType.startsWith('audio/'))) {
        newHeaders.set('Content-Type', 'application/octet-stream');
        newHeaders.set('Content-Disposition', 'attachment');
    }
    return new Response(response.body, { status: response.status, headers: newHeaders });
}
```

### 1.4 修复错误堆栈信息泄露 (Functions/api/manage/_middleware.js)
**状态**： ✅ 已修复（代码审计发现）
**问题描述**：`errorHandling` 函数在捕获异常时，将 `err.message` 和 `err.stack` 完整地写入了 HTTP 响应体。攻击者可以通过构造触发异常的请求来获取服务器内部的路径、变量名等堆栈信息，辅助进一步攻击。
**修复方案**：将错误响应改为通用提示，错误详情仅保留在服务端 `console.error` 日志中。

```javascript
// 原代码（危险）
return new Response(`${err.message}\n${err.stack}`, { status: 500 });

// 修复后
return new Response('Internal Server Error', { status: 500 });
```

---

## 2. 频率限制方案 (Rate Limiting)

鉴于 Cloudflare 免费版和 Telegram API 的限制，建议采用 **Cloudflare WAF** + **应用层简单限流** 的组合策略。

### 2.1 限制条件分析
*   **Cloudflare Free Plan**: 提供有限的 WAF 规则（Rate Limiting 规则通常允许 1 条免费，或作为 WAF 自定义规则的一部分）。
*   **Telegram Bot API**: 
    *   全局限制：约 30 条消息/秒。
    *   群组限制：20 条消息/分钟。
    *   文件上传：并发过多可能导致超时或 `429 Too Many Requests`。

### 2.2 实施方案
### 2.2 实施方案
**方案 A: Cloudflare WAF (可选，受限于免费版额度)**
*注：Cloudflare 免费版现已限制自定义 Rate Limiting 规则的灵活性。请检查你的控制台是否仍能创建。*
1.  登录 Cloudflare Dashboard -> Security -> WAF -> Rate Limiting rules。
2.  如果不允许创建高级规则，可以尝试使用标准 WAF 规则屏蔽特定恶意特征。

**方案 B: 代码层简单的 KV 限流 (Functions/upload.js)**
由于 WAF 免费版限制，可考虑在代码层面实现限流。
*   逻辑：每次上传前，读取 `KV:ratelimit:IP`。如果值 > 5，拒绝。否则值+1，并设置过期时间 60秒。
*   *状态*：需修改代码实现 (暂未实施)。
*   *缺点*：会消耗一定的 KV 读写额度 (每天 10万次写，1000万次读)。

---

## 3. 进阶安全讨论 (Advanced Security)

### 3.1 Cloudflare Access (替代 Basic Auth 的更优方案)
你提到的关于 `BASIC_USER` 的替代方案。
在 Cloudflare Pages 环境下，**Cloudflare Access (Zero Trust)** 是最佳实践，完全优于代码里的 Basic Auth。

*   **原理**：Cloudflare 在流量到达你的 Pages Function 之前拦截请求，要求用户通过 Google/GitHub/邮件验证码登录。
*   **优点**：
    1.  **零代码**：不需要在代码里写 `_middleware.js` 来处理密码验证。
    2.  **安全性极高**：由 Cloudflare 验证，支持 2FA（双因素认证）。
    3.  **日志审计**：可以看到谁（哪个邮箱）在什么时候访问了后台。
    4.  **免费额度**：Zero Trust 免费版支持 50 个用户，足够个人使用。
*   **配置步骤**：
    1.  在 Cloudflare Dash -> Zero Trust -> Access -> Applications -> Add an application。
    2.  选择 `Self-hosted`。
    3.  Application Domain: `你的域名/admin.html` 和 `你的域名/api/manage/*`。
    4.  Policy: Allow emails -> `你的邮箱`。
    5.  保存。
    6.  **代码清理**：配置好 Access 后，你可以直接删除 `_middleware.js` 中的 Basic Auth 逻辑，完全依赖 Access。

### 3.2 XSS 漏洞再确认 (XSS Security Check)
关于之前的 XSS 担忧，这里进行详细确认：

**现状分析**:
1.  **上传逻辑 (`upload.js`)**: 虽然对 image/audio/video 做了分类，但对于未知类型（`else` 分支），它会使用 `sendDocument` 上传到 Telegram。Telegram **允许**上传 `.html`, `.svg`, `.js` 等文件。
2.  **访问逻辑 (`file/[id].js`)**: 代码通过 `fetch` 从 Telegram 获取文件流，并直接 `return response`。
    *   这意味着 Telegram 返回的 HTTP Headers 会被原样透传给用户浏览器。
    *   如果攻击者上传了一个 `malicious.html`。
    *   用户访问 `https://你的域名/file/xxxxxx.html`。
    *   如果 Telegram 的响应头中 Content-Type 是 `text/html`，或者没有 Content-Type 且浏览器嗅探为 HTML，**XSS 脚本就会执行**。

**结论**: **存在高风险**。Telegram 对于 `sendDocument` 上传的文件，回源时虽常标记为 `application/octet-stream`，但如果你的 Worker 没强行覆盖 `Content-Type`，且 URL 后缀是 `.html`，部分浏览器仍可能渲染它。

**状态**： ✅ 已修复
**修复建议**:
在 `file/[id].js` 中，强制覆盖 `Content-Type` 或添加安全头。

```javascript
// (在 file/[id].js 返回 response 前修改)
const newHeaders = new Headers(response.headers);
// 强制添加安全头
newHeaders.set('X-Content-Type-Options', 'nosniff');

// 如果不是白名单的图片/视频类型，强制下载，不给浏览器渲染机会
const contentType = newHeaders.get('Content-Type');
if (!contentType || (!contentType.startsWith('image/') && !contentType.startsWith('video/'))) {
    newHeaders.set('Content-Type', 'application/octet-stream');
    newHeaders.set('Content-Disposition', 'attachment');
}

return new Response(response.body, {
    status: response.status,
    headers: newHeaders
});
```
