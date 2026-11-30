/** 从 R2 提供上传的媒体文件（友链头像等） */
export const onRequest: PagesFunction<{ MODELS?: R2Bucket }> = async (context) => {
	const url = new URL(context.request.url);
	const key = url.pathname.replace(/^\/media\//, "");
	if (!key || !context.env.MODELS) {
		return new Response("Not found", { status: 404 });
	}

	const obj = await context.env.MODELS.get(key);
	if (!obj) return new Response("Not found", { status: 404 });

	const headers = new Headers();
	obj.writeHttpMetadata(headers);
	headers.set("etag", obj.httpEtag);
	headers.set("Cache-Control", "public, max-age=31536000, immutable");
	headers.set("Access-Control-Allow-Origin", "*");

	return new Response(obj.body, { status: 200, headers });
};
