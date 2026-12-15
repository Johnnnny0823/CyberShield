"use client";

import { useId, useRef } from "react";

/** Native <input type="file"> renders in the browser's language ("Choose File / No file chosen").
 *  This keeps the real input (accessible, works with Playwright setInputFiles) but shows a zh-TW control. */
export default function FilePicker({
  label,
  accept,
  file,
  onChange,
  hint,
  ariaLabel,
}: {
  label?: string;
  accept: string;
  file: File | null;
  onChange: (f: File | null) => void;
  hint?: string;
  ariaLabel?: string;
}) {
  const id = useId();
  const ref = useRef<HTMLInputElement>(null);
  const size = file
    ? file.size < 1024 * 1024
      ? `${Math.max(1, Math.round(file.size / 1024))} KB`
      : `${(file.size / 1024 / 1024).toFixed(1)} MB`
    : "";
  return (
    <div className="file-picker">
      {label && <label htmlFor={id}>{label}</label>}
      <div className="file-row">
        <input
          ref={ref}
          id={id}
          className="visually-hidden"
          type="file"
          accept={accept}
          aria-label={ariaLabel ?? label}
          onChange={(e) => onChange(e.target.files?.[0] ?? null)}
        />
        <button type="button" className="btn ghost small" onClick={() => ref.current?.click()}>
          選擇檔案
        </button>
        <span className={file ? "file-name" : "file-name muted"}>
          {file ? `${file.name}（${size}）` : "尚未選擇檔案"}
        </span>
        {file && (
          <button
            type="button"
            className="linkish"
            onClick={() => {
              if (ref.current) ref.current.value = "";
              onChange(null);
            }}
          >
            移除
          </button>
        )}
      </div>
      {hint && <p className="hint">{hint}</p>}
    </div>
  );
}
