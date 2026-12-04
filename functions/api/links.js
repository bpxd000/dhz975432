// 这是运行在 Cloudflare 边缘服务器上的后端代码
// 安全加固：POST 保存链接必须携带正确的 X-Admin-Pwd 请求头，
// 密码以加盐哈希存放在 KV 的 admin_auth 键中（与 config.js / auth.js 共用同一套校验）。

async function sha256Hex(str) {
const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}

function randomHex(n) {
const a = new Uint8Array(n);
crypto.getRandomValues(a);
return [...a].map(b => b.toString(16).padStart(2, "0")).join("");
}

async function getAuth(env) {
const raw = await env.NAV_DB.get("admin_auth");
if (raw) {
try { return JSON.parse(raw);} catch (e) {}
}
// 迁移：旧版把明文密码存在 site_config.adminPwd 中，首次运行时转为哈希并删除明文
let legacy = "admin888";
const cfgRaw = await env.NAV_DB.get("site_config");
if (cfgRaw) {
try {
const cfg = JSON.parse(cfgRaw);
if (cfg.adminPwd) {
legacy = cfg.adminPwd;
delete cfg.adminPwd;
await env.NAV_DB.put("site_config", JSON.stringify(cfg));
}
} catch (e) {}
}
const salt = randomHex(16);
const auth = { salt: salt, hash: await sha256Hex(salt + ":" + legacy)};
await env.NAV_DB.put("admin_auth", JSON.stringify(auth));
return auth;
}

async function checkPwd(env, pwd) {
if (!pwd) return false;
const auth = await getAuth(env);
return (await sha256Hex(auth.salt + ":" + pwd)) === auth.hash;
}

function jsonResp(obj, status) {
return new Response(JSON.stringify(obj), {
status: status || 200,
headers: { "Content-Type": "application/json"}
});
}

export async function onRequest(context) {
const { request, env} = context;

// 如果前端是 GET 请求，说明是来数据的（公开读取）
if (request.method === "GET") {
const data = await env.NAV_DB.get("custom_links");
return new Response(data || "[]", {
headers: { "Content-Type": "application/json"}
});
}

// 如果前端是 POST 请求，说明管理员修改了链接，来数据的（必须通过密码校验）
if (request.method === "POST") {
const pwd = request.headers.get("X-Admin-Pwd") || "";
if (!(await checkPwd(env, pwd))) {
return jsonResp({ success: false, error: "unauthorized"}, 401);
}
try {
const body = await request.text(); // 获取前端发来的 JSON 数据
// 将数据存入 KV 数据库
await env.NAV_DB.put("custom_links", body);
return jsonResp({ success: true, message: "保存成功"});
} catch (error) {
return jsonResp({ success: false, message: "保存失败"}, 500);
}
}

return new Response("Method not allowed", { status: 405});
}
