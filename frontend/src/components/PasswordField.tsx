"use client";

import { useId, useState } from "react";

export const MIN_PASSWORD = 15;
export const MIN_PASSWORD_WITH_MFA = 8;

/** Counts Unicode code points after NFC, exactly like the server (NIST SP 800-63B-4). */
export const pwLength = (s: string) => [...s.normalize("NFC")].length;

const ALPHABET = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/** 4 groups of 5 random characters (≈ 115 bits) — for people who let the browser / a password manager remember it. */
export function generatePassword(): string {
  const bytes = new Uint32Array(20);
  crypto.getRandomValues(bytes);
  const chars = [...bytes].map((b) => ALPHABET[b % ALPHABET.length]);
  return [0, 5, 10, 15].map((i) => chars.slice(i, i + 5).join("")).join("-");
}

export default function PasswordField({
  label,
  value,
  onChange,
  autoComplete = "new-password",
  showGenerator = true,
  showMeter = true,
  min = MIN_PASSWORD,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  autoComplete?: string;
  showGenerator?: boolean;
  showMeter?: boolean;
  min?: number;
}) {
  const id = useId();
  const [visible, setVisible] = useState(false);
  const n = pwLength(value);
  const ok = n >= min;
  return (
    <div className="pw-field">
      <label htmlFor={id}>{label}</label>
      <div className="pw-input">
        <input
          id={id}
          type={visible ? "text" : "password"}
          autoComplete={autoComplete}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          spellCheck={false}
        />
        <button type="button" className="btn ghost small" onClick={() => setVisible(!visible)} aria-pressed={visible}>
          {visible ? "隱藏" : "顯示"}
        </button>
      </div>
      {showMeter && (
        <div className="pw-meta">
          <span className={ok ? "pw-count ok" : "pw-count"} data-testid="pw-count">
            {ok ? "✓ " : ""}
            {n} / {min} 字元
          </span>
          {showGenerator && (
            <button
              type="button"
              className="linkish"
              onClick={() => {
                onChange(generatePassword());
                setVisible(true);
              }}
            >
              幫我產生一組
            </button>
          )}
        </div>
      )}
      {showMeter && (
        <p className="hint">
          {min < MIN_PASSWORD
            ? `你已啟用兩步驟驗證，密碼至少 ${min} 個字元即可。不需要大小寫或符號，不會要求定期更換。`
            : "長度夠就好，不需要大小寫或符號。可以用一句好記的話（中文一個字算一個字元，例如「我家的貓每天早上七點準時叫我起床」），或按「幫我產生一組」並讓瀏覽器記住。啟用兩步驟驗證後，最短只要 8 個字元。不會要求定期更換。"}
        </p>
      )}
    </div>
  );
}
