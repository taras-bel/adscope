import { createSignal, For, Show, onMount, onCleanup } from "solid-js";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

type Line = { line: string; kind: string };

const CHECKS = [
  "kerberoast", "asrep", "unconstrained", "constrained", "rbcd", "admincount",
  "policy", "maq", "stale", "neverexpires", "acl", "trusts", "gpp",
  "localgroups", "sessions", "os", "descpassword", "krbtgt",
];

export default function App() {
  const [host, setHost] = createSignal("");
  const [port, setPort] = createSignal("389");
  const [ssl, setSsl] = createSignal(false);
  const [starttls, setStarttls] = createSignal(false);
  const [insecure, setInsecure] = createSignal(false);
  const [domain, setDomain] = createSignal("");
  const [username, setUsername] = createSignal("");
  const [password, setPassword] = createSignal("");
  const [hash, setHash] = createSignal("");
  const [bindDn, setBindDn] = createSignal("");
  const [baseDn, setBaseDn] = createSignal("");
  const [checks, setChecks] = createSignal<string[]>([]);
  const [staleDays, setStaleDays] = createSignal(180);
  const [shares, setShares] = createSignal(false);
  const [search, setSearch] = createSignal("");
  const [searchDepth, setSearchDepth] = createSignal(2);
  const [jsonOut, setJsonOut] = createSignal("adscope.json");

  const [running, setRunning] = createSignal(false);
  const [status, setStatus] = createSignal("idle");
  const [lines, setLines] = createSignal<Line[]>([]);
  const [exportPath, setExportPath] = createSignal("");

  let unlisten: (() => void) | undefined;
  onMount(async () => {
    const u1 = await listen<Line>("job-line", (e) => setLines((l) => [...l, e.payload]));
    const u2 = await listen<string>("job-status", (e) => setStatus(e.payload));
    const u3 = await listen<string>("job-finished", (e) => {
      setRunning(false);
      setStatus(e.payload ? "error: " + e.payload : "finished");
    });
    unlisten = () => { u1(); u2(); u3(); };
  });
  onCleanup(() => unlisten?.());

  function toggleCheck(c: string) {
    const cur = checks();
    setChecks(cur.includes(c) ? cur.filter((x) => x !== c) : [...cur, c]);
  }

  async function start() {
    setLines([]);
    setExportPath("");
    setRunning(true);
    setStatus("starting...");
    try {
      await invoke("start_job", {
        cfg: {
          host: host(),
          port: Number(port()) || 389,
          ssl: ssl(),
          starttls: starttls(),
          insecure: insecure(),
          domain: domain(),
          username: username(),
          password: password(),
          hash: hash(),
          bindDn: bindDn(),
          baseDn: baseDn(),
          checks: checks().join(","),
          staleDays: staleDays(),
          shares: shares(),
          search: search(),
          searchDepth: searchDepth(),
          json: jsonOut(),
        },
      });
    } catch (e) {
      setRunning(false);
      setStatus("error: " + String(e));
    }
  }

  async function stop() {
    await invoke("stop_job");
    setStatus("stopping...");
  }

  async function exportLog() {
    const text = lines().map((l) => l.line).join("\n");
    const path = await invoke<string>("export_log", { text });
    setExportPath(path);
  }

  return (
    <main>
      <header>
        <h1>AdScope</h1>
        <p class="sub">AD assessment &amp; privilege checks</p>
      </header>

      <section class="card">
        <div class="row">
          <label>LDAP host
            <input value={host()} onInput={(e) => setHost(e.currentTarget.value)}
              placeholder="dc01.corp.local" autocapitalize="off" spellcheck={false} />
          </label>
          <label>Port
            <input type="number" min="1" max="65535" value={port()}
              onInput={(e) => setPort(e.currentTarget.value)} />
          </label>
        </div>
        <div class="row checks">
          <label><input type="checkbox" checked={ssl()} onChange={(e) => setSsl(e.currentTarget.checked)} /> tls</label>
          <label><input type="checkbox" checked={starttls()} onChange={(e) => setStarttls(e.currentTarget.checked)} /> starttls</label>
          <label><input type="checkbox" checked={insecure()} onChange={(e) => setInsecure(e.currentTarget.checked)} /> insecure</label>
        </div>
        <div class="row">
          <label>Domain
            <input value={domain()} onInput={(e) => setDomain(e.currentTarget.value)}
              placeholder="corp.local" autocapitalize="off" spellcheck={false} />
          </label>
          <label>User
            <input value={username()} onInput={(e) => setUsername(e.currentTarget.value)}
              autocapitalize="off" spellcheck={false} />
          </label>
        </div>
        <div class="row">
          <label>Password
            <input type="password" value={password()} onInput={(e) => setPassword(e.currentTarget.value)} />
          </label>
          <label>NT hash
            <input value={hash()} onInput={(e) => setHash(e.currentTarget.value)}
              placeholder="32 hex chars" autocapitalize="off" spellcheck={false} />
          </label>
        </div>
        <div class="row">
          <label>Bind DN
            <input value={bindDn()} onInput={(e) => setBindDn(e.currentTarget.value)}
              autocapitalize="off" spellcheck={false} />
          </label>
          <label>Base DN
            <input value={baseDn()} onInput={(e) => setBaseDn(e.currentTarget.value)}
              placeholder="DC=CORP,DC=LOCAL" autocapitalize="off" spellcheck={false} />
          </label>
        </div>
      </section>

      <section class="card">
        <h2>Checks (empty = all)</h2>
        <div class="chips">
          <For each={CHECKS}>
            {(c) => (
              <button class={checks().includes(c) ? "chip on" : "chip"} onClick={() => toggleCheck(c)}>{c}</button>
            )}
          </For>
        </div>
        <div class="row">
          <label>Stale days
            <input type="number" min="1" value={staleDays()}
              onInput={(e) => setStaleDays(+e.currentTarget.value || 180)} />
          </label>
          <label>Search depth
            <input type="number" min="0" max="6" value={searchDepth()}
              onInput={(e) => setSearchDepth(+e.currentTarget.value || 0)} />
          </label>
        </div>
        <div class="row checks">
          <label><input type="checkbox" checked={shares()} onChange={(e) => setShares(e.currentTarget.checked)} /> enumerate shares</label>
        </div>
        <label>Search terms (comma separated)
          <input value={search()} onInput={(e) => setSearch(e.currentTarget.value)}
            placeholder="password,secret" autocapitalize="off" spellcheck={false} />
        </label>
        <label>JSON output
          <input value={jsonOut()} onInput={(e) => setJsonOut(e.currentTarget.value)}
            autocapitalize="off" spellcheck={false} />
        </label>
        <div class="row">
          <button class="primary" disabled={running() || !host() || !domain() || !username()} onClick={start}>Run</button>
          <button disabled={!running()} onClick={stop}>Stop</button>
        </div>
        <p class="status">status: {status()}</p>
      </section>

      <section class="card">
        <div class="row between">
          <h2>Findings ({lines().length})</h2>
          <button disabled={lines().length === 0} onClick={exportLog}>Export</button>
        </div>
        <Show when={exportPath()}><p class="path">{exportPath()}</p></Show>
        <Show when={lines().length > 0} fallback={<p class="empty">Nothing yet.</p>}>
          <pre class="log">
            <For each={lines()}>{(l) => <span class={l.kind === "err" ? "err" : ""}>{l.line}{"\n"}</span>}</For>
          </pre>
        </Show>
      </section>

      <footer>Authorized testing only.</footer>
    </main>
  );
}
