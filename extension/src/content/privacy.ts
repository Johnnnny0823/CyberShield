// AI Privacy Shield content script. Runs only on AI sites the user granted (optional host permission).
// Detection and masking happen here, in the page; the only thing sent to the service worker is rule IDs and
// per-type counts. It warns and offers masking — it never blocks the site's own send button (ADR / PHASE2_REVIEW X4).
// SF-5 note: the banner's shadow root is OPEN and lives in the page's DOM, so page script can read and restyle it.
// It is not an isolation boundary (a closed root would not be one either). What stops forged clicks is the
// isTrusted check below plus the service worker's own validation, rate limit and sender-derived site.
import { compileCustom, detectSensitive, mask, ruleFor, type Span } from "../lib/privacy";

const LABEL: Record<string, string> = {
  private_key: "私鑰",
  aws_access_key: "AWS 金鑰",
  github_token: "GitHub Token",
  slack_token: "Slack Token",
  google_api_key: "Google API Key",
  api_key: "API Key",
  jwt: "JWT",
  bearer_token: "Bearer Token",
  url_credentials: "網址中的帳密",
  password_assignment: "密碼／金鑰設定",
  email: "Email",
  tw_national_id: "身分證字號",
  tw_mobile: "手機號碼",
  credit_card: "信用卡號",
};

type Editable = HTMLTextAreaElement | HTMLElement;
let custom: [string, RegExp][] = [];
let host: HTMLElement | null = null;
let current: { el: Editable; spans: Span[]; counts: Record<string, number> } | null = null;
const dismissed = new WeakMap<Editable, string>();

function readText(el: Editable): string {
  return el instanceof HTMLTextAreaElement || el instanceof HTMLInputElement ? el.value : (el.innerText ?? "");
}

function writeText(el: Editable, value: string): void {
  if (el instanceof HTMLTextAreaElement || el instanceof HTMLInputElement) {
    const setter = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), "value")?.set;
    setter ? setter.call(el, value) : (el.value = value);
  } else {
    el.textContent = value; // contenteditable: formatting is lost when masking (documented limitation)
  }
  el.dispatchEvent(new Event("input", { bubbles: true }));
}

function banner(): HTMLElement {
  if (host) return host;
  host = document.createElement("cybershield-privacy");
  const root = host.attachShadow({ mode: "open" });
  root.innerHTML = `
    <style>
      .b{position:fixed;right:16px;bottom:16px;z-index:2147483647;max-width:360px;font:14px/1.5 system-ui,"Microsoft JhengHei",sans-serif;
         background:#fff;color:#1b2430;border:2px solid #c0392b;border-radius:10px;padding:12px 14px;box-shadow:0 6px 24px rgba(0,0,0,.2)}
      .t{font-weight:700;color:#c0392b;margin-bottom:4px} .r{margin:8px 0 0;display:flex;gap:8px}
      button{border:0;border-radius:6px;padding:6px 12px;cursor:pointer;font:inherit}
      .m{background:#1f5fbf;color:#fff} .i{background:#eef2f7;color:#1b2430} .n{font-size:12px;color:#5b6676;margin-top:6px}
    </style>
    <div class="b" role="alert">
      <div class="t">AI Privacy Shield：送出前請注意</div>
      <div class="d"></div>
      <div class="r"><button class="m" type="button">遮罩敏感資料</button><button class="i" type="button">忽略</button></div>
      <div class="n">偵測在本機進行，內容不會傳送給 CyberShield。</div>
    </div>`;
  // Only a real user click counts; page script can dispatch synthetic clicks into an open shadow root.
  root.querySelector(".m")!.addEventListener("click", (e) => e.isTrusted && act("mask"));
  root.querySelector(".i")!.addEventListener("click", (e) => e.isTrusted && act("ignore"));
  (host as HTMLElement & { _root?: ShadowRoot })._root = root;
  document.documentElement.appendChild(host);
  return host;
}

function show(counts: Record<string, number>): void {
  const h = banner() as HTMLElement & { _root?: ShadowRoot };
  const summary = Object.entries(counts)
    .map(([k, v]) => `${LABEL[k] ?? k} ×${v}`)
    .join("、");
  h._root!.querySelector(".d")!.textContent = `偵測到：${summary}`;
  h.style.display = "";
  h.setAttribute("data-cs-summary", summary);
}

function hide(): void {
  if (host) host.style.display = "none";
}

function act(kind: "mask" | "ignore"): void {
  if (!current) return;
  const { el, spans, counts } = current;
  if (kind === "mask") writeText(el, mask(readText(el), spans));
  else dismissed.set(el, readText(el));
  // No site field: the service worker derives it from sender.url.
  void chrome.runtime.sendMessage({
    type: "privacy-event",
    action: "masked-or-ignored",
    rules: ruleFor(spans),
    counts,
  });
  current = null;
  hide();
}

let timer: number | undefined;

/** The editable field an event belongs to: a textarea, or the outermost contenteditable host (not an inner <p>). */
function editableOf(target: EventTarget | null): Editable | null {
  if (target instanceof HTMLTextAreaElement) return target;
  if (!(target instanceof HTMLElement) || !target.isContentEditable) return null;
  let el: HTMLElement = target;
  while (el.parentElement?.isContentEditable) el = el.parentElement;
  return el;
}

function scheduleCheck(el: Editable): void {
  clearTimeout(timer);
  timer = window.setTimeout(() => {
    const text = readText(el);
    if (dismissed.get(el) === text) return;
    const { spans, counts } = detectSensitive(text, custom);
    if (!spans.length) {
      current = null;
      hide();
      return;
    }
    current = { el, spans, counts };
    show(counts);
  }, 300);
}

function onInput(e: Event): void {
  if (!e.isTrusted) return; // page-scripted input (and our own masking write) never raises the banner
  const el = editableOf(e.target);
  if (el) scheduleCheck(el);
}

// Rich editors (e.g. ProseMirror on chatgpt.com) handle paste themselves and fire no "input" event, so a pasted
// secret was never checked. A real paste schedules the same check; the 300 ms delay lets the editor insert the text.
function onPaste(e: Event): void {
  if (!e.isTrusted) return;
  const el = editableOf(e.target);
  if (el) scheduleCheck(el);
}

// SF-2: ask the service worker for the two things this script needs; it no longer reads settings (token, API URL).
void chrome.runtime
  .sendMessage({ type: "privacy-config" })
  .then((cfg?: { enabled?: boolean; customRules?: unknown }) => {
    if (!cfg?.enabled) return;
    custom = compileCustom((cfg.customRules ?? []) as Parameters<typeof compileCustom>[0]);
    document.addEventListener("input", onInput, true);
    document.addEventListener("paste", onPaste, true);
    document.documentElement.setAttribute("data-cybershield-privacy", "active");
  });
