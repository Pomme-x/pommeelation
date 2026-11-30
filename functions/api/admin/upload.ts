import { json, requireAdmin, type Env } from "../../_lib/auth";

export interface EnvWithR2 extends Env {
	MODELS?: R2Bucket;
}

const MAX_BYTES = 4 * 1024 * 1024; // 4MB
const ALLOWED = new Set(["image/png", "image/jpeg", "image/webp", "image/gif", "image/svg+xml"]);

function extOf(type: string, name: string): string {
	const byName = /\.([a-zA-Z0-9]+)$/.exec(name || "");
	if (byName) return byName[1].toLowerCase();
	if (type === "image/png") return "png";
	if (type === "image/jpeg") return "jpg";
	if (type === "image/webp") return "webp";
	if (type === "image/gif") return "gif";
	if (type === "image/svg+xml") return "svg";
	return "bin";
}

/** 上传友链头像到 R2，返回 /media/... 地址 */
export const onRequestPost: PagesFunction<EnvWithR2> = async (context) => {
	const admin = await requireAdmin(context.env, context.request);
	if (!admin) return json({ error: "没有权限" }, 403);
	if (!context.env.MODELS) return json({ error: "R2 未绑定" }, 500);

	let form: FormData;
	try {
		form = await context.request.formData();
	} catch {
		return json({ error: "请上传文件" }, 400);
	}

	const file = form.get("file");
	if (!(file instanceof File)) return json({ error: "没有文件" }, 400);
	if (file.size > MAX_BYTES) return json({ error: "图片太大（限 4MB）" }, 400);
	if (!ALLOWED.has(file.type)) return json({ error: "只支持图片格式" }, 400);

	const ext = extOf(file.type, file.name);
	const key = `friends/${Date.now()}-${Math.random().toString(36).slice(2, 8)}.${ext}`;
	await context.env.MODELS.put(key, await file.arrayBuffer(), {
		httpMetadata: { contentType: file.type },
	});

	return json({ ok: true, url: "/media/" + key, key });
};
