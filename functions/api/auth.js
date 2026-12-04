// 管理员登录校验接口：前端把输入的密码 POST 到这里，由后端比对加盐哈希。
// 密码哈希存放在 KV 的 admin_auth 键中，明文密码不再下发到前端。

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
        try { return JSON.parse(raw); } catch (e) {}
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
    const auth = { salt: salt, hash: await sha256Hex(salt + ":" + legacy) };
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
        headers: { "Content-Type": "application/json" }
    });
}

export async function onRequest(context) {
    const { request, env } = context;

    if (request.method === "POST") {
        try {
            const body = await request.json();
            const ok = await checkPwd(env, body.password || "");
            if (ok) return jsonResp({ success: true });
            return jsonResp({ success: false }, 401);
        } catch (error) {
            return jsonResp({ success: false }, 400);
        }
    }

    return new Response("Method not allowed", { status: 405 });
}
