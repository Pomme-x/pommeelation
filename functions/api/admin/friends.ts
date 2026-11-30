import { json, requireAdmin, type Env } from "../../_lib/auth";
import { ghGetFile, ghPutFile } from "../../_lib/github";

export interface EnvWithGithub extends Env {
	GITHUB_TOKEN?: string;
	GITHUB_REPO?: string;
	GITHUB_BRANCH?: string;
}

const FILE = "src/config/friends-data.json";

function cleanFriend(f: any) {
	return {
		title: String(f?.title || "").trim(),
		imgurl: String(f?.imgurl || "").trim(),
		desc: String(f?.desc || "").trim(),
		siteurl: String(f?.siteurl || "").trim(),
		tags: Array.isArray(f?.tags) ? f.tags.map((t: any) => String(t).trim()).filter(Boolean) : [],
		weight: Number(f?.weight) || 5,
		enabled: f?.enabled !== false,
	};
}

export const onRequestGet: PagesFunction<EnvWithGithub> = async (context) => {
	const admin = await requireAdmin(context.env, context.request);
	if (!admin) return json({ error: "没有权限" }, 403);

	const file = await ghGetFile(context.env, FILE);
	if (!file) return json({ friends: [] });

	try {
		const data = JSON.parse(file.content);
		return json({ friends: Array.isArray(data.friends) ? data.friends : [] });
	} catch {
		return json({ friends: [] });
	}
};

export const onRequestPost: PagesFunction<EnvWithGithub> = async (context) => {
	const admin = await requireAdmin(context.env, context.request);
	if (!admin) return json({ error: "没有权限" }, 403);

	let body: any = {};
	try {
		body = await context.request.json();
	} catch {
		return json({ error: "参数错误" }, 400);
	}

	const list = Array.isArray(body.friends) ? body.friends.map(cleanFriend) : [];
	for (const f of list) {
		if (!f.title || !f.siteurl) return json({ error: "名字和链接必须填写" }, 400);
	}

	const content = JSON.stringify({ friends: list }, null, "\t") + "\n";
	const ok = await ghPutFile(context.env, FILE, content, "chore: 更新友链");
	if (!ok) return json({ error: "写入失败" }, 500);

	return json({ ok: true, friends: list });
};
