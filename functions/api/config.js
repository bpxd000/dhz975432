// 处理全局配置（壁纸、主题）的后端接口
// 安全加固：管理员密码以加盐哈希存放在 KV 的 admin_auth 键中，
// GET 不再返回 adminPwd；POST 必须携带正确的 X-Admin-Pwd 请求头。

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

    // 获取云端配置（公开读取，但永不返回密码字段）
    if (request.method === "GET") {
        await getAuth(env); // 触发旧明文密码迁移（如有）
        const data = await env.NAV_DB.get("site_config");
        let cfg = {};
        if (data) {
            try { cfg = JSON.parse(data); } catch (e) { cfg = {}; }
        }
        delete cfg.adminPwd;
        return jsonResp(cfg);
    }

    // 管理员保存云端配置（必须通过密码校验）
    if (request.method === "POST") {
        const pwd = request.headers.get("X-Admin-Pwd") || "";
        if (!(await checkPwd(env, pwd))) {
            return jsonResp({ success: false, error: "unauthorized" }, 401);
        }
        try {
            const body = await request.text();
            const cfg = JSON.parse(body);
            // 前端改密码时会在配置里带上 adminPwd：转为哈希保存，且不写入 site_config
            if (cfg.adminPwd) {
                const salt = randomHex(16);
                const auth = { salt: salt, hash: await sha256Hex(salt + ":" + cfg.adminPwd) };
                await env.NAV_DB.put("admin_auth", JSON.stringify(auth));
                delete cfg.adminPwd;
            }
            await env.NAV_DB.put("site_config", JSON.stringify(cfg));
            return jsonResp({ success: true });
        } catch (error) {
            return jsonResp({ success: false }, 500);
        }
    }

    return new Response("Method not allowed", { status: 405 });
}
