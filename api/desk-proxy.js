// Proxy /api/desk/* to the desk. DESK_ORIGIN stays in the project env.
// vercel.json rewrites every desk path onto this one function as ?rest=

export const config = { api: { bodyParser: false } };

function routeOf(req) {
  const raw = req.url || "/";
  let url;
  try {
    url = new URL(raw, "http://localhost");
  } catch (err) {
    url = new URL("http://localhost/");
  }
  const rest = req.query && req.query.rest;
  const params = new URLSearchParams(url.search);
  params.delete("rest");
  const search = params.toString() ? "?" + params.toString() : "";
  if (rest) {
    const suffix = Array.isArray(rest) ? rest.join("/") : String(rest);
    return { suffix: suffix.replace(/^\/+/, ""), search: search };
  }
  return { suffix: "", search: search };
}

export default async function handler(req, res) {
  const origin = process.env.DESK_ORIGIN;
  if (!origin) {
    res.status(503).json({ error: "The order desk is not reachable." });
    return;
  }
  const routed = routeOf(req);
  if (!routed.suffix) {
    res.status(404).json({ error: "Not found." });
    return;
  }
  const target = origin.replace(/\/$/, "") + "/" + routed.suffix + routed.search;
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const body = Buffer.concat(chunks);
  const headers = {};
  if (req.headers["content-type"]) headers["content-type"] = req.headers["content-type"];
  if (req.headers["stripe-signature"]) headers["stripe-signature"] = req.headers["stripe-signature"];
  let upstream;
  try {
    upstream = await fetch(target, {
      method: req.method,
      headers,
      body: req.method === "GET" || req.method === "HEAD" ? undefined : body,
    });
  } catch (err) {
    res.status(503).json({ error: "The order desk is not reachable." });
    return;
  }
  const text = await upstream.text();
  res.status(upstream.status);
  const type = upstream.headers.get("content-type");
  if (type) res.setHeader("content-type", type);
  res.send(text);
}
