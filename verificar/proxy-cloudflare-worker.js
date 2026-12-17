// Proxy CORS minimo para o verificador assina (Cloudflare Worker — plano gratuito).
// Uso: GET https://<seu-worker>.workers.dev/?url=https%3A%2F%2Fsite.com.br%2F...
// Implantacao: Cloudflare Dashboard -> Workers & Pages -> Create Worker -> cole este codigo -> Deploy.
// Opcional: troque ALLOWED_HOSTS para restringir os destinos.

const ALLOWED_HOSTS = null; // ex.: ["meusite.com.br", "thiagobcdev.github.io"] ou null para permitir qualquer host

export default {
  async fetch(request) {
    const url = new URL(request.url);
    const target = url.searchParams.get("url");
    if (!target) {
      return new Response("Informe ?url=<url codificada>", { status: 400 });
    }
    let targetUrl;
    try {
      targetUrl = new URL(target);
    } catch {
      return new Response("url invalida", { status: 400 });
    }
    if (targetUrl.protocol !== "https:" && targetUrl.protocol !== "http:") {
      return new Response("protocolo nao suportado", { status: 400 });
    }
    if (ALLOWED_HOSTS && !ALLOWED_HOSTS.includes(targetUrl.hostname)) {
      return new Response("host nao permitido", { status: 403 });
    }
    const response = await fetch(targetUrl.toString(), {
      redirect: "follow",
      headers: { "user-agent": "assina-verificador-proxy/1.0" },
    });
    const headers = new Headers();
    const contentType = response.headers.get("content-type");
    if (contentType) {
      headers.set("content-type", contentType);
    }
    headers.set("access-control-allow-origin", "*");
    headers.set("cache-control", "no-store");
    return new Response(response.body, { status: response.status, headers });
  },
};
