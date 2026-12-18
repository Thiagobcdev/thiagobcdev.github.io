/* Verificador publico assina/v1 — logica portavel (WebCrypto + fetch), sem dependencias Node. */
export const SPEC_VERSION = "assinatura/v1";
function normalizeHttpUrl(value) {
    try {
        const parsed = new URL(value);
        if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
            return undefined;
        }
        return parsed.toString();
    }
    catch {
        return undefined;
    }
}
/**
 * Resolve `?url=` e `?id=` da pagina publica do verificador.
 * `?id=` usa a lista de projetos publicos (`projetos-publicos.json`) para achar a URL.
 */
export function resolveVerifierTarget(search, publicProjects = []) {
    const raw = search.startsWith("?") ? search.slice(1) : search;
    const params = new URLSearchParams(raw);
    const id = (params.get("id") ?? "").trim();
    const rawUrl = (params.get("url") ?? "").trim();
    if (rawUrl !== "") {
        const normalized = normalizeHttpUrl(rawUrl);
        if (!normalized) {
            return { message: "O parametro url da pagina nao e uma URL http(s) valida." };
        }
        return id ? { url: rawUrl, id } : { url: rawUrl };
    }
    if (id !== "") {
        const projects = Array.isArray(publicProjects) ? publicProjects : [];
        const match = projects.find((item) => isRecord(item) && item.id === id);
        if (match && typeof match.url === "string" && match.url.trim() !== "") {
            const normalized = normalizeHttpUrl(match.url.trim());
            if (normalized) {
                return { url: match.url.trim(), id };
            }
        }
        return {
            id,
            message: `Projeto ${id}: informe a URL do site abaixo para verificar. O ID sozinho nao traz a URL quando o projeto nao esta na lista publica.`,
        };
    }
    return {};
}
const BASE64_RE = /^[A-Za-z0-9+/]*={0,2}$/;
// ---------- JCS (RFC 8785) ----------
export function canonicalizeJcs(value) {
    return serializeJcs(value, "$");
}
function failJcs(path, message) {
    throw new Error(`${message} (em ${path})`);
}
function serializeJcs(value, path) {
    if (value === null) {
        return "null";
    }
    const type = typeof value;
    if (type === "boolean") {
        return value ? "true" : "false";
    }
    if (type === "number") {
        const n = value;
        if (!Number.isFinite(n)) {
            failJcs(path, "numero nao finito nao e permitido em JSON");
        }
        return JSON.stringify(n) ?? failJcs(path, "numero invalido");
    }
    if (type === "string") {
        return JSON.stringify(value) ?? failJcs(path, "string invalida");
    }
    if (type === "bigint" || type === "undefined" || type === "function" || type === "symbol") {
        failJcs(path, `tipo nao suportado: ${type}`);
    }
    if (Array.isArray(value)) {
        const items = [];
        for (let i = 0; i < value.length; i++) {
            const item = value[i];
            if (item === undefined || typeof item === "function" || typeof item === "symbol") {
                failJcs(`${path}[${i}]`, "elemento de array nao e um valor JSON valido");
            }
            items.push(serializeJcs(item, `${path}[${i}]`));
        }
        return `[${items.join(",")}]`;
    }
    if (type === "object") {
        const proto = Object.getPrototypeOf(value);
        if (proto !== Object.prototype && proto !== null) {
            failJcs(path, "apenas objetos simples sao permitidos");
        }
        const obj = value;
        const keys = Object.keys(obj)
            .filter((key) => obj[key] !== undefined)
            .sort();
        const pairs = [];
        for (const key of keys) {
            pairs.push(`${JSON.stringify(key) ?? failJcs(path, "chave invalida")}:${serializeJcs(obj[key], `${path}.${key}`)}`);
        }
        return `{${pairs.join(",")}}`;
    }
    failJcs(path, "valor JSON invalido");
}
// ---------- bytes / base64 / sha256 / ed25519 ----------
export function utf8Bytes(value) {
    return new TextEncoder().encode(value);
}
export function decodeBase64(value) {
    const binary = globalThis.atob(value);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
}
export function encodeBase64(bytes) {
    let binary = "";
    for (const byte of bytes) {
        binary += String.fromCharCode(byte);
    }
    return globalThis.btoa(binary);
}
export function isValidBase64(value) {
    return value.length > 0 && value.length % 4 === 0 && BASE64_RE.test(value);
}
export function bytesToHex(bytes) {
    let hex = "";
    for (const byte of bytes) {
        hex += byte.toString(16).padStart(2, "0");
    }
    return hex;
}
export async function sha256(bytes) {
    const data = bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
    const digest = await globalThis.crypto.subtle.digest("SHA-256", data);
    return new Uint8Array(digest);
}
export async function sha256Hex(bytes) {
    return bytesToHex(await sha256(bytes));
}
export async function sha256Base64(bytes) {
    return encodeBase64(await sha256(bytes));
}
export async function fingerprintPublicKey(publicKeyBase64) {
    if (!isValidBase64(publicKeyBase64) || decodeBase64(publicKeyBase64).length !== 32) {
        throw new Error("Chave publica invalida (esperados 32 bytes em base64)");
    }
    return `SHA256:${await sha256Base64(decodeBase64(publicKeyBase64))}`;
}
export async function verifyEd25519(publicKeyBase64, data, signatureBase64) {
    try {
        if (!isValidBase64(publicKeyBase64) || !isValidBase64(signatureBase64)) {
            return false;
        }
        const rawPublicKey = decodeBase64(publicKeyBase64);
        const signature = decodeBase64(signatureBase64);
        if (rawPublicKey.length !== 32 || signature.length !== 64) {
            return false;
        }
        const key = await globalThis.crypto.subtle.importKey("raw", rawPublicKey.buffer.slice(rawPublicKey.byteOffset, rawPublicKey.byteOffset + rawPublicKey.byteLength), { name: "Ed25519" }, false, ["verify"]);
        const message = data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
        const sig = signature.buffer.slice(signature.byteOffset, signature.byteOffset + signature.byteLength);
        return await globalThis.crypto.subtle.verify({ name: "Ed25519" }, key, sig, message);
    }
    catch {
        return false;
    }
}
// ---------- fetch helpers ----------
async function fetchText(fetchImpl, url) {
    try {
        const response = await fetchImpl(url, {
            redirect: "follow",
            headers: { accept: "application/json, text/plain, */*" },
        });
        if (!response.ok) {
            return { ok: false, error: `HTTP ${response.status}` };
        }
        return { ok: true, text: await response.text() };
    }
    catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        return {
            ok: false,
            error: `${message} (pode ser bloqueio de CORS; use o proxy ou cole o manifest)`,
        };
    }
}
async function fetchBytes(fetchImpl, url) {
    try {
        const response = await fetchImpl(url, { redirect: "follow" });
        if (!response.ok) {
            return { ok: false, error: `HTTP ${response.status}` };
        }
        return { ok: true, bytes: new Uint8Array(await response.arrayBuffer()) };
    }
    catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        return {
            ok: false,
            error: `${message} (pode ser bloqueio de CORS; use o proxy ou cole o manifest)`,
        };
    }
}
function isRecord(value) {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}
// ---------- manifest / identity shape checks ----------
const ID_RE = /^[A-Z]{2,6}-[0-9]{4}-[0-9]{4,}$/;
const FP_RE = /^SHA256:[A-Za-z0-9+/]{43}=$/;
const HASH_RE = /^sha256:[0-9a-f]{64}$/;
const PUB_RE = /^[A-Za-z0-9+/]{43}=$/;
const SIG_RE = /^[A-Za-z0-9+/]{86}==$/;
function validateManifestShape(value) {
    const errors = [];
    if (!isRecord(value)) {
        return ["Manifest deve ser um objeto JSON"];
    }
    if (value.spec !== SPEC_VERSION) {
        errors.push('spec deve ser "assinatura/v1"');
    }
    if (typeof value.id !== "string" || !ID_RE.test(value.id)) {
        errors.push("id invalido");
    }
    const projeto = value.projeto;
    if (!isRecord(projeto)) {
        errors.push("projeto ausente");
    }
    else {
        if (typeof projeto.slug !== "string" || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(projeto.slug)) {
            errors.push("projeto.slug invalido");
        }
        if (typeof projeto.nome !== "string" || projeto.nome.length === 0) {
            errors.push("projeto.nome invalido");
        }
        if (!Array.isArray(projeto.tipos) ||
            projeto.tipos.length === 0 ||
            !projeto.tipos.every((item) => typeof item === "string")) {
            errors.push("projeto.tipos invalido");
        }
    }
    const autor = value.autor;
    if (!isRecord(autor)) {
        errors.push("autor ausente");
    }
    else {
        if (typeof autor.id !== "string" || autor.id.length === 0) {
            errors.push("autor.id invalido");
        }
        if (typeof autor.nome !== "string" || autor.nome.length === 0) {
            errors.push("autor.nome invalido");
        }
        if (typeof autor.site !== "string" || !/^https?:\/\//i.test(autor.site)) {
            errors.push("autor.site invalido");
        }
        if (typeof autor.chaveFingerprint !== "string" || !FP_RE.test(autor.chaveFingerprint)) {
            errors.push("autor.chaveFingerprint invalido");
        }
        if (typeof autor.chavePublica !== "string" || !PUB_RE.test(autor.chavePublica)) {
            errors.push("autor.chavePublica invalida");
        }
    }
    if (typeof value.criadoEm !== "string" || typeof value.registroEm !== "string") {
        errors.push("criadoEm/registroEm invalidos");
    }
    if (typeof value.versao !== "string" || value.versao.length === 0) {
        errors.push("versao invalida");
    }
    const conteudo = value.conteudo;
    if (!isRecord(conteudo)) {
        errors.push("conteudo obrigatorio em manifest selado");
    }
    else {
        if (conteudo.tipo !== "diretorio" && conteudo.tipo !== "arquivo" && conteudo.tipo !== "lista") {
            errors.push("conteudo.tipo invalido");
        }
        if (conteudo.algoritmo !== "sha256") {
            errors.push("conteudo.algoritmo invalido");
        }
        if (typeof conteudo.hash !== "string" || !HASH_RE.test(conteudo.hash)) {
            errors.push("conteudo.hash invalido");
        }
        if (!Number.isInteger(conteudo.totalArquivos)) {
            errors.push("conteudo.totalArquivos invalido");
        }
    }
    const assinatura = value.assinatura;
    if (!isRecord(assinatura)) {
        errors.push("assinatura obrigatoria em manifest selado");
    }
    else {
        if (assinatura.algoritmo !== "ed25519") {
            errors.push("assinatura.algoritmo invalido");
        }
        if (typeof assinatura.valor !== "string" || !SIG_RE.test(assinatura.valor)) {
            errors.push("assinatura.valor invalido");
        }
        if (typeof assinatura.assinadoEm !== "string") {
            errors.push("assinatura.assinadoEm invalido");
        }
    }
    return errors;
}
function validateIdentityShape(value) {
    const errors = [];
    if (!isRecord(value)) {
        return ["Identidade deve ser um objeto JSON"];
    }
    if (value.spec !== SPEC_VERSION) {
        errors.push('spec deve ser "assinatura/v1"');
    }
    const autor = value.autor;
    if (!isRecord(autor) ||
        typeof autor.id !== "string" ||
        typeof autor.nome !== "string" ||
        typeof autor.site !== "string") {
        errors.push("autor invalido");
    }
    if (!Array.isArray(value.chaves) || value.chaves.length === 0) {
        errors.push("chaves ausente/vazio");
    }
    else {
        for (const key of value.chaves) {
            if (!isRecord(key) ||
                typeof key.id !== "string" ||
                key.algoritmo !== "ed25519" ||
                typeof key.publica !== "string" ||
                typeof key.fingerprint !== "string" ||
                typeof key.criadaEm !== "string" ||
                typeof key.status !== "string") {
                errors.push("chave malformada");
                break;
            }
        }
    }
    if (!Array.isArray(value.ancoras)) {
        errors.push("ancoras ausente");
    }
    else if (!value.ancoras.every((item) => isRecord(item) &&
        typeof item.id === "string" &&
        typeof item.tipo === "string" &&
        typeof item.provedor === "string" &&
        typeof item.local === "string")) {
        errors.push("ancoras malformadas");
    }
    return errors;
}
function signingInput(manifest) {
    const unsigned = {};
    for (const [key, value] of Object.entries(manifest)) {
        if (key !== "assinatura" && value !== undefined) {
            unsigned[key] = value;
        }
    }
    return utf8Bytes(`${SPEC_VERSION}\0${canonicalizeJcs(unsigned)}`);
}
function encodePath(path) {
    return path
        .split("/")
        .map((segment) => encodeURIComponent(segment))
        .join("/");
}
function computeDirectoryHash(entries) {
    const sorted = [...entries].sort((a, b) => a.caminho < b.caminho ? -1 : a.caminho > b.caminho ? 1 : 0);
    // sincrono via hash previamente? precisa Promise; ver verifyUrlContent
    return canonicalizeJcs(sorted);
}
async function hashDirectoryEntries(entries) {
    const canonical = computeDirectoryHash(entries);
    return `sha256:${await sha256Hex(utf8Bytes(canonical))}`;
}
async function verifyUrlContent(manifest, manifestUrl, artifactBaseUrl, fetchImpl) {
    const outcome = { ok: true, listChecked: false, errors: [], warnings: [] };
    const conteudo = manifest.conteudo;
    if (!isRecord(conteudo)) {
        outcome.ok = false;
        outcome.errors.push("Manifest sem conteudo");
        return outcome;
    }
    const listName = typeof conteudo.listaArquivos === "string" ? conteudo.listaArquivos : "";
    if (!listName) {
        outcome.warnings.push("Manifest sem lista de arquivos; conteudo remoto nao verificado");
        return outcome;
    }
    const listUrl = new URL(listName, manifestUrl).toString();
    const fetchedList = await fetchText(fetchImpl, listUrl);
    if (!fetchedList.ok) {
        outcome.ok = false;
        outcome.errors.push(`Nao foi possivel baixar a lista de arquivos (${listUrl}): ${fetchedList.error}`);
        return outcome;
    }
    let listRaw;
    try {
        listRaw = JSON.parse(fetchedList.text);
    }
    catch {
        outcome.ok = false;
        outcome.errors.push("Lista de arquivos remota invalida (JSON)");
        return outcome;
    }
    if (!isRecord(listRaw) ||
        listRaw.spec !== SPEC_VERSION ||
        listRaw.tipo !== "arvore-arquivos" ||
        listRaw.algoritmo !== "sha256" ||
        typeof listRaw.hash !== "string" ||
        !Array.isArray(listRaw.arquivos)) {
        outcome.ok = false;
        outcome.errors.push("Lista de arquivos remota invalida");
        return outcome;
    }
    const list = listRaw;
    outcome.listChecked = true;
    if (list.hash !== conteudo.hash || list.totalArquivos !== conteudo.totalArquivos) {
        outcome.ok = false;
        outcome.errors.push("Lista de arquivos diverge de conteudo.hash/totalArquivos");
        return outcome;
    }
    if (list.arquivos.length !== list.totalArquivos) {
        outcome.ok = false;
        outcome.errors.push("totalArquivos da lista nao corresponde ao tamanho de arquivos");
    }
    const checked = [];
    for (const rawEntry of list.arquivos) {
        if (!isRecord(rawEntry) ||
            typeof rawEntry.caminho !== "string" ||
            typeof rawEntry.tamanho !== "number" ||
            typeof rawEntry.sha256 !== "string") {
            outcome.ok = false;
            outcome.errors.push("Entrada de arquivo invalida na lista");
            continue;
        }
        const entry = rawEntry;
        const fileUrl = new URL(encodePath(entry.caminho), artifactBaseUrl).toString();
        const fetched = await fetchBytes(fetchImpl, fileUrl);
        if (!fetched.ok) {
            outcome.ok = false;
            outcome.errors.push(`Arquivo remoto ausente ou inacessivel: ${entry.caminho} (${fetched.error})`);
            continue;
        }
        const sha = await sha256Hex(fetched.bytes);
        if (sha !== entry.sha256 || fetched.bytes.length !== entry.tamanho) {
            outcome.ok = false;
            outcome.errors.push(`Arquivo remoto adulterado: ${entry.caminho}`);
        }
        checked.push({ caminho: entry.caminho, tamanho: fetched.bytes.length, sha256: sha });
    }
    outcome.conferidos = checked.length;
    const calculated = conteudo.tipo === "arquivo" && checked.length === 1
        ? `sha256:${checked[0]?.sha256 ?? ""}`
        : await hashDirectoryEntries(checked);
    outcome.hashCalculated = calculated;
    if (calculated !== conteudo.hash) {
        outcome.ok = false;
        outcome.errors.push("Hash do conteudo remoto diverge de conteudo.hash (artefato adulterado)");
    }
    return outcome;
}
export function parseDnsTxtRecord(value) {
    let text = value.trim();
    if (text.startsWith('"') && text.endsWith('"')) {
        text = text.slice(1, -1);
    }
    const fields = {};
    for (const part of text.split(";")) {
        const trimmed = part.trim();
        if (!trimmed) {
            continue;
        }
        const eq = trimmed.indexOf("=");
        if (eq <= 0) {
            return null;
        }
        fields[trimmed.slice(0, eq).trim()] = trimmed.slice(eq + 1).trim();
    }
    const { v, id, fp, pub } = fields;
    if (!v || !id || !fp || !pub) {
        return null;
    }
    return { v, id, fp, pub };
}
async function queryDohTxt(fetchImpl, name) {
    const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=TXT`;
    try {
        const response = await fetchImpl(url, { headers: { accept: "application/dns-json" } });
        if (!response.ok) {
            return { error: `DoH HTTP ${response.status}` };
        }
        const data = (await response.json());
        return {
            answers: (data.Answer ?? [])
                .map((item) => item.data)
                .filter((item) => typeof item === "string"),
        };
    }
    catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        return { error: `${message} (CORS/rede no DoH)` };
    }
}
function keyUsableAt(key, dateIso) {
    const date = Date.parse(dateIso);
    if (Number.isNaN(date)) {
        return { ok: false, reason: "data de assinatura invalida" };
    }
    if (Date.parse(key.criadaEm) > date) {
        return { ok: false, reason: "chave criada depois da assinatura" };
    }
    if (key.status === "revogada" &&
        typeof key.revogadaEm === "string" &&
        Date.parse(key.revogadaEm) <= date) {
        return { ok: false, reason: "chave revogada antes da assinatura" };
    }
    return { ok: true };
}
async function checkIdentityKey(identity, expected) {
    const autor = identity.autor;
    if (!isRecord(autor) || autor.id !== expected.authorId) {
        return { ok: false, detail: "autor.id divergente" };
    }
    const chaves = Array.isArray(identity.chaves) ? identity.chaves : [];
    const key = chaves.find((item) => isRecord(item) && item.fingerprint === expected.fingerprint);
    if (!key) {
        return { ok: false, detail: "fingerprint do manifest nao encontrado na identidade" };
    }
    if (typeof key.publica !== "string") {
        return { ok: false, detail: "chave publica invalida na identidade" };
    }
    let computed;
    try {
        computed = await fingerprintPublicKey(key.publica);
    }
    catch {
        return { ok: false, detail: "chave publica invalida na identidade" };
    }
    if (computed !== expected.fingerprint) {
        return { ok: false, detail: "fingerprint declarado nao corresponde a chave publica" };
    }
    if (key.publica !== expected.publicKey) {
        return { ok: false, detail: "chave publica difere da usada no manifest" };
    }
    if (typeof key.criadaEm !== "string" || typeof key.status !== "string") {
        return { ok: false, detail: "chave malformada na identidade" };
    }
    const usable = keyUsableAt({
        criadaEm: key.criadaEm,
        status: key.status,
        revogadaEm: typeof key.revogadaEm === "string" ? key.revogadaEm : null,
    }, expected.signedAt);
    if (!usable.ok) {
        return { ok: false, detail: usable.reason ?? "chave nao utilizavel na data" };
    }
    return { ok: true };
}
async function evaluateAnchor(anchor, expected, fetchImpl) {
    const base = {
        id: anchor.id ?? anchor.tipo,
        tipo: anchor.tipo,
        provedor: anchor.provedor,
        local: anchor.local,
        status: "indisponivel",
    };
    if (anchor.tipo === "dns-txt") {
        const dns = await queryDohTxt(fetchImpl, anchor.local);
        if ("error" in dns) {
            return { ...base, detalhe: dns.error };
        }
        if (dns.answers.length === 0) {
            return { ...base, detalhe: "nenhum registro TXT encontrado" };
        }
        for (const answer of dns.answers) {
            const fields = parseDnsTxtRecord(answer);
            if (!fields) {
                continue;
            }
            let pubFp = "";
            try {
                pubFp = await fingerprintPublicKey(fields.pub);
            }
            catch {
                pubFp = "";
            }
            if (fields.v === "assina1" &&
                fields.id === expected.authorId &&
                fields.fp === expected.fingerprint &&
                pubFp === expected.fingerprint &&
                fields.pub === expected.publicKey) {
                return { ...base, status: "ok" };
            }
        }
        return {
            ...base,
            status: "divergente",
            detalhe: "registro TXT nao corresponde ao autor/chave do manifest",
        };
    }
    if (anchor.tipo === "keyoxide") {
        return { ...base, status: "ignorada", detalhe: "ancora keyoxide ainda nao suportada" };
    }
    const fetched = await fetchText(fetchImpl, anchor.local);
    if (!fetched.ok) {
        return { ...base, detalhe: fetched.error };
    }
    let parsed;
    try {
        parsed = JSON.parse(fetched.text);
    }
    catch {
        return { ...base, status: "divergente", detalhe: "JSON malformado" };
    }
    const shapeErrors = validateIdentityShape(parsed);
    if (shapeErrors.length > 0) {
        return { ...base, status: "divergente", detalhe: "identidade invalida na ancora" };
    }
    const keyCheck = await checkIdentityKey(parsed, expected);
    if (!keyCheck.ok) {
        return { ...base, status: "divergente", detalhe: keyCheck.detail };
    }
    return { ...base, status: "ok" };
}
function inferProviderFromSite(siteUrl) {
    try {
        const host = new URL(siteUrl).hostname.toLowerCase();
        if (host.endsWith(".github.io") || host === "github.io") {
            return "github";
        }
        if (host.endsWith(".gitlab.io") || host === "gitlab.io") {
            return "gitlab";
        }
        if (host.endsWith(".codeberg.page") || host === "codeberg.page") {
            return "codeberg";
        }
    }
    catch {
        // ignore
    }
    return "site-autor";
}
async function verifyAnchors(manifest, fetchImpl) {
    const errors = [];
    const warnings = [];
    const ancoras = [];
    const autor = manifest.autor;
    const assinatura = manifest.assinatura;
    const expected = {
        fingerprint: String(autor.chaveFingerprint ?? ""),
        publicKey: String(autor.chavePublica ?? ""),
        authorId: String(autor.id ?? ""),
        signedAt: String(assinatura.assinadoEm ?? manifest.registroEm ?? ""),
    };
    const site = String(autor.site ?? "");
    let discoveryUrl;
    try {
        discoveryUrl = new URL(".well-known/assina-identidade.json", site.endsWith("/") ? site : `${site}/`).toString();
    }
    catch {
        errors.push("autor.site invalido para descoberta de identidade");
        return { ancoras, errors, warnings, identityOk: false, conflict: false };
    }
    const discovery = await fetchText(fetchImpl, discoveryUrl);
    if (!discovery.ok) {
        ancoras.push({
            tipo: "https",
            provedor: inferProviderFromSite(site),
            local: discoveryUrl,
            status: "indisponivel",
            detalhe: discovery.error,
        });
        errors.push(`Nao foi possivel obter a identidade em ${discoveryUrl}: ${discovery.error}`);
        return { ancoras, errors, warnings, identityOk: false, conflict: false };
    }
    let parsed;
    try {
        parsed = JSON.parse(discovery.text);
    }
    catch {
        errors.push("Identidade em autor.site nao e JSON valido");
        ancoras.push({
            tipo: "https",
            provedor: inferProviderFromSite(site),
            local: discoveryUrl,
            status: "divergente",
            detalhe: "JSON malformado",
        });
        return { ancoras, errors, warnings, identityOk: false, conflict: true };
    }
    const shapeErrors = validateIdentityShape(parsed);
    if (shapeErrors.length > 0) {
        errors.push(`Identidade em autor.site invalida: ${shapeErrors.join("; ")}`);
        ancoras.push({
            tipo: "https",
            provedor: inferProviderFromSite(site),
            local: discoveryUrl,
            status: "divergente",
            detalhe: "schema invalido",
        });
        return { ancoras, errors, warnings, identityOk: false, conflict: true };
    }
    const identity = parsed;
    const discoveryKey = await checkIdentityKey(identity, expected);
    if (!discoveryKey.ok) {
        errors.push(`Identidade em autor.site diverge do manifest: ${discoveryKey.detail}`);
        ancoras.push({
            tipo: "https",
            provedor: inferProviderFromSite(site),
            local: discoveryUrl,
            status: "divergente",
            detalhe: discoveryKey.detail,
        });
        return { ancoras, errors, warnings, identityOk: false, conflict: true };
    }
    const identityAnchors = Array.isArray(identity.ancoras)
        ? identity.ancoras.filter((item) => typeof item.id === "string" &&
            typeof item.tipo === "string" &&
            typeof item.provedor === "string" &&
            typeof item.local === "string")
        : [];
    const normalizedDiscovery = discoveryUrl.replace(/\/+$/, "");
    const discoveryMatchedAnchor = identityAnchors.find((anchor) => (anchor.tipo === "https" || anchor.tipo === "git") &&
        String(anchor.local).replace(/\/+$/, "") === normalizedDiscovery);
    for (const anchor of identityAnchors) {
        ancoras.push(await evaluateAnchor({
            id: String(anchor.id),
            tipo: String(anchor.tipo),
            provedor: String(anchor.provedor),
            local: String(anchor.local),
        }, expected, fetchImpl));
    }
    if (!discoveryMatchedAnchor) {
        ancoras.push({
            id: "descoberta",
            tipo: "https",
            provedor: inferProviderFromSite(site),
            local: discoveryUrl,
            status: "ok",
        });
    }
    const conflict = ancoras.some((anchor) => anchor.status === "divergente");
    if (conflict) {
        errors.push("Ancoras divergentes entre si (conflito de identidade)");
        return { ancoras, errors, warnings, identityOk: false, conflict: true };
    }
    const providers = new Set();
    for (const anchor of ancoras) {
        if (anchor.status === "ok") {
            providers.add(anchor.provedor.toLowerCase());
        }
    }
    let siteHost = "";
    try {
        siteHost = new URL(site).host.toLowerCase();
    }
    catch {
        siteHost = "";
    }
    const hasDns = ancoras.some((anchor) => anchor.status === "ok" && anchor.tipo === "dns-txt");
    const hasHttpsSameHost = ancoras.some((anchor) => {
        if (anchor.status !== "ok" || anchor.tipo !== "https") {
            return false;
        }
        try {
            return new URL(anchor.local).host.toLowerCase() === siteHost;
        }
        catch {
            return false;
        }
    });
    const domainOwn = siteHost !== "" && hasDns && hasHttpsSameHost;
    const identityOk = domainOwn || providers.size >= 2;
    if (!identityOk) {
        errors.push(`Identidade confirmada em ${providers.size} provedor(es) independente(s); minimo 2 (ou DNS+HTTPS do dominio proprio)`);
    }
    if (providers.size === 1 && !domainOwn) {
        warnings.push("Apenas uma ancora independente confirmou a chave (modo sem dominio exige 2)");
    }
    return { ancoras, errors, warnings, identityOk, conflict: false };
}
async function loadTarget(options, fetchImpl) {
    if (options.manifestText && options.manifestText.trim() !== "") {
        let parsed;
        try {
            parsed = JSON.parse(options.manifestText);
        }
        catch {
            throw new Error("Manifest colado nao e JSON valido");
        }
        if (!isRecord(parsed)) {
            throw new Error("Manifest colado deve ser um objeto JSON");
        }
        const loaded = { manifest: parsed };
        if (options.targetUrl && options.targetUrl.trim() !== "") {
            const base = new URL(options.targetUrl.endsWith("/") ? options.targetUrl : `${options.targetUrl}/`);
            loaded.manifestUrl = new URL(".well-known/assinatura.json", base).toString();
            loaded.artifactBaseUrl = base.toString();
        }
        return loaded;
    }
    const target = options.targetUrl?.trim() ?? "";
    if (target === "") {
        throw new Error("Informe a URL do site/manifest ou cole o manifest");
    }
    let url;
    try {
        url = new URL(target);
    }
    catch {
        throw new Error("URL invalida");
    }
    if (url.protocol !== "https:" && url.protocol !== "http:") {
        throw new Error("URL deve usar http ou https");
    }
    let manifestUrl;
    let artifactBaseUrl;
    if (url.pathname.endsWith(".json")) {
        manifestUrl = url.toString();
        artifactBaseUrl = new URL("../", url).toString();
    }
    else {
        const base = url.toString().endsWith("/") ? url.toString() : `${url.toString()}/`;
        manifestUrl = new URL(".well-known/assinatura.json", base).toString();
        artifactBaseUrl = base;
    }
    const fetched = await fetchText(fetchImpl, manifestUrl);
    if (!fetched.ok) {
        throw new Error(`Nao foi possivel baixar o manifest em ${manifestUrl}: ${fetched.error}`);
    }
    let parsed;
    try {
        parsed = JSON.parse(fetched.text);
    }
    catch {
        throw new Error("Manifest remoto nao e JSON valido");
    }
    if (!isRecord(parsed)) {
        throw new Error("Manifest remoto deve ser um objeto JSON");
    }
    return { manifest: parsed, manifestUrl, artifactBaseUrl };
}
export async function verifyBrowser(options = {}) {
    const fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    const result = {
        ok: false,
        status: "erro",
        ancoras: [],
        erros: [],
        avisos: [],
    };
    if (options.targetUrl) {
        result.alvo = options.targetUrl;
    }
    let loaded;
    try {
        loaded = await loadTarget(options, fetchImpl);
    }
    catch (error) {
        result.erros.push(error instanceof Error ? error.message : String(error));
        return result;
    }
    const manifest = loaded.manifest;
    const shapeErrors = validateManifestShape(manifest);
    if (shapeErrors.length > 0) {
        result.status = "invalido";
        result.erros.push(...shapeErrors.map((item) => `Manifest invalido: ${item}`));
        return result;
    }
    result.manifest = manifest;
    const autor = manifest.autor;
    result.autor = {
        id: String(autor.id),
        nome: String(autor.nome),
        site: String(autor.site),
        fingerprint: String(autor.chaveFingerprint),
    };
    // 1) fingerprint + assinatura (WebCrypto)
    let fingerprint = "";
    try {
        fingerprint = await fingerprintPublicKey(String(autor.chavePublica));
    }
    catch {
        fingerprint = "";
    }
    const errors = [];
    if (fingerprint === "" || fingerprint !== autor.chaveFingerprint) {
        errors.push("chaveFingerprint nao corresponde a chavePublica do autor");
    }
    const assinatura = manifest.assinatura;
    const signatureValid = await verifyEd25519(String(autor.chavePublica), signingInput(manifest), String(assinatura.valor));
    result.assinatura = { valida: signatureValid, assinadoEm: String(assinatura.assinadoEm) };
    if (!signatureValid) {
        errors.push("Assinatura Ed25519 invalida");
    }
    if (errors.length > 0) {
        result.status = "invalido";
        result.erros.push(...errors);
        return result;
    }
    // 2) conteudo (quando ha URL base)
    let contentOk = true;
    if (loaded.manifestUrl && loaded.artifactBaseUrl) {
        const content = await verifyUrlContent(manifest, loaded.manifestUrl, loaded.artifactBaseUrl, fetchImpl);
        result.erros.push(...content.errors);
        result.avisos.push(...content.warnings);
        contentOk = content.ok;
        const conteudo = manifest.conteudo;
        const contentResult = {
            tipo: String(conteudo.tipo ?? ""),
            hashEsperado: String(conteudo.hash ?? ""),
            listaConferida: content.listChecked,
        };
        if (content.hashCalculated !== undefined) {
            contentResult.hashCalculado = content.hashCalculated;
        }
        if (typeof conteudo.totalArquivos === "number") {
            contentResult.totalArquivosEsperado = conteudo.totalArquivos;
        }
        if (content.conferidos !== undefined) {
            contentResult.arquivosConferidos = content.conferidos;
        }
        result.conteudo = contentResult;
    }
    else {
        result.avisos.push("Conteudo nao verificado (informe a URL do site para baixar os arquivos ou verifique apenas o manifest)");
    }
    // 3) ancoras
    let anchorOk = true;
    let anchorConflict = false;
    if (options.offline) {
        result.avisos.push("Modo offline: ancoras de identidade nao verificadas");
    }
    else {
        const anchorResult = await verifyAnchors(manifest, fetchImpl);
        result.ancoras = anchorResult.ancoras;
        result.erros.push(...anchorResult.errors);
        result.avisos.push(...anchorResult.warnings);
        anchorOk = anchorResult.identityOk;
        anchorConflict = anchorResult.conflict;
    }
    if (!contentOk) {
        result.status = "adulterado";
        return result;
    }
    if (anchorConflict) {
        result.status = "conflito";
        return result;
    }
    if (!anchorOk) {
        result.status = "ancora-unica";
        return result;
    }
    result.status = "valido";
    result.ok = true;
    return result;
}
//# sourceMappingURL=verifier.js.map