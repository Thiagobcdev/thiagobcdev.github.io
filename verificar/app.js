import { resolveVerifierTarget, verifyBrowser } from "./verifier.js";

const form = document.getElementById("form");
const urlInput = document.getElementById("url");
const manifestInput = document.getElementById("manifest");
const offlineInput = document.getElementById("offline");
const submitButton = document.getElementById("submit");
const resultSection = document.getElementById("result");
const hint = document.getElementById("hint");

/** @param {string} tag @param {Record<string, string>} [attrs] @param {Array<Node|string>} [children] */
function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key === "class") {
      node.className = value;
    } else {
      node.setAttribute(key, value);
    }
  }
  for (const child of children) {
    node.append(child);
  }
  return node;
}

function statusClass(status) {
  if (status === "valido") return "ok";
  if (status === "ancora-unica" || status === "conflito") return "warn";
  return "bad";
}

function statusSummary(result) {
  switch (result.status) {
    case "valido":
      return "Selo válido: a assinatura confere com a chave pública do autor e as âncoras independentes confirmam a identidade.";
    case "adulterado":
      return "Conteúdo adulterado: o arquivo publicado não corresponde ao hash selado.";
    case "invalido":
      return "Selo inválido: a assinatura ou o manifest não confere.";
    case "conflito":
      return "Conflito de identidade: as âncoras públicas discordam entre si.";
    case "ancora-unica":
      return "Identidade não confirmada: há menos de duas âncoras independentes.";
    case "erro":
      return "Não foi possível concluir a verificação. Confira a URL e tente novamente (ou cole o manifest).";
    default:
      return "Verificação concluída.";
  }
}

function row(label, value) {
  return [el("dt", {}, [label]), el("dd", {}, [value])];
}

function renderResult(result) {
  resultSection.replaceChildren();
  resultSection.hidden = false;

  const status = el("span", { class: `badge ${statusClass(result.status)}` }, [
    String(result.status).toUpperCase(),
  ]);
  resultSection.append(el("h2", {}, [status]));
  resultSection.append(el("p", { class: "summary" }, [statusSummary(result)]));
  if (result.alvo) {
    resultSection.append(el("p", { class: "muted" }, [`Alvo: ${result.alvo}`]));
  }

  const dl = el("dl");
  if (result.manifest) {
    dl.append(
      ...row(
        "Projeto",
        `${result.manifest.projeto?.nome ?? ""} (${result.manifest.projeto?.slug ?? ""})`,
      ),
    );
    dl.append(...row("ID", String(result.manifest.id ?? "")));
    dl.append(...row("Versão", String(result.manifest.versao ?? "")));
  }
  if (result.autor) {
    dl.append(...row("Autor", `${result.autor.nome} <${result.autor.id}>`));
    dl.append(...row("Fingerprint", result.autor.fingerprint));
  }
  if (result.assinatura) {
    dl.append(
      ...row(
        "Assinatura Ed25519",
        result.assinatura.valida ? `válida (${result.assinatura.assinadoEm ?? ""})` : "inválida",
      ),
    );
  }
  if (result.conteudo) {
    const c = result.conteudo;
    const hash =
      c.hashCalculado !== undefined && c.hashCalculado !== c.hashEsperado
        ? `${c.hashEsperado} (calculado: ${c.hashCalculado} — DIVERGE)`
        : c.hashEsperado;
    dl.append(...row("Conteúdo", `${c.tipo} · ${hash}`));
    if (c.arquivosConferidos !== undefined) {
      dl.append(
        ...row(
          "Arquivos conferidos",
          `${c.arquivosConferidos}${c.totalArquivosEsperado !== undefined ? ` de ${c.totalArquivosEsperado}` : ""}`,
        ),
      );
    }
  }
  resultSection.append(dl);

  if (Array.isArray(result.ancoras) && result.ancoras.length > 0) {
    resultSection.append(el("h3", {}, ["Âncoras de identidade"]));
    const tbody = el("tbody");
    for (const anchor of result.ancoras) {
      tbody.append(
        el("tr", {}, [
          el("td", {}, [anchor.status]),
          el("td", {}, [anchor.id ?? ""]),
          el("td", {}, [`${anchor.provedor}/${anchor.tipo}`]),
          el("td", {}, [anchor.local]),
          el("td", {}, [anchor.detalhe ?? ""]),
        ]),
      );
    }
    const thead = el("thead", {}, [
      el(
        "tr",
        {},
        ["Status", "ID", "Provedor/Tipo", "Local", "Detalhe"].map((h) => el("th", {}, [h])),
      ),
    ]);
    resultSection.append(el("table", {}, [thead, tbody]));
  }

  if (result.erros?.length > 0) {
    resultSection.append(el("h3", {}, ["Erros"]));
    resultSection.append(
      el(
        "ul",
        { class: "errors" },
        result.erros.map((error) => el("li", {}, [error])),
      ),
    );
  }
  if (result.avisos?.length > 0) {
    resultSection.append(el("h3", {}, ["Avisos"]));
    resultSection.append(
      el(
        "ul",
        { class: "warnings" },
        result.avisos.map((warning) => el("li", {}, [warning])),
      ),
    );
  }
  const details = el("details", {}, [
    el("summary", {}, ["JSON completo"]),
    el("pre", {}, [JSON.stringify(result, null, 2)]),
  ]);
  resultSection.append(details);
}

async function runVerification() {
  submitButton.disabled = true;
  submitButton.textContent = "Verificando...";
  resultSection.hidden = false;
  resultSection.replaceChildren(
    el("p", { class: "muted" }, ["Consultando manifest, conteúdo e âncoras..."]),
  );
  try {
    const result = await verifyBrowser({
      targetUrl: urlInput.value.trim(),
      manifestText: manifestInput.value,
      offline: offlineInput.checked,
    });
    renderResult(result);
  } catch (error) {
    renderResult({
      ok: false,
      status: "erro",
      ancoras: [],
      erros: [error instanceof Error ? error.message : String(error)],
      avisos: [],
    });
  } finally {
    submitButton.disabled = false;
    submitButton.textContent = "Verificar";
  }
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  await runVerification();
});

async function loadPublicProjects() {
  try {
    const response = await fetch(new URL("../projetos-publicos.json", window.location.href), {
      headers: { accept: "application/json" },
    });
    if (!response.ok) {
      return [];
    }
    const data = await response.json();
    return Array.isArray(data?.projetos) ? data.projetos : [];
  } catch {
    return [];
  }
}

async function initFromQuery() {
  const search = window.location.search;
  if (!search) {
    return;
  }
  const params = new URLSearchParams(search);
  const needsPublicList = params.has("id") && !params.has("url");
  const publicProjects = needsPublicList ? await loadPublicProjects() : [];
  const target = resolveVerifierTarget(search, publicProjects);
  if (target.url) {
    urlInput.value = target.url;
    await runVerification();
    return;
  }
  if (target.message) {
    hint.textContent = target.message;
    hint.hidden = false;
  }
}

void initFromQuery();
