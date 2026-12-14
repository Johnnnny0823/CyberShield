import { Link } from "@/lib/router";

// zh-TW 404 for unmatched URLs and notFound() (UI_UX_REVIEW_2026-11-30 Phase D). Wording only: it does not
// say whether a record exists in another company, so cross-tenant 404 behaviour is unchanged.
export default function NotFound() {
  return (
    <section className="card" aria-labelledby="nf-title">
      <h1 id="nf-title">找不到這個頁面</h1>
      <p>網址可能打錯了，或這筆資料不存在、已被刪除，或不屬於你目前所在的企業。</p>
      <p className="hint">如果你是從書籤或舊連結進來，請改從選單重新進入。</p>
      <p className="actions">
        <Link className="btn" href="/">
          回到總覽
        </Link>{" "}
        <Link className="btn ghost" href="/findings">
          查看發現事項
        </Link>
      </p>
    </section>
  );
}
