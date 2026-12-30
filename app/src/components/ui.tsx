import type { KeyboardEvent, ReactNode } from "react";
import type { RiskLevel, Severity } from "../lib/types";

export function Header(props: { title: ReactNode; detail?: ReactNode; actions?: ReactNode; above?: ReactNode }) {
  return (
    <header className="page-header">
      <div className="page-title">
        {props.above}
        <h1>{props.title}</h1>
        {props.detail && <p>{props.detail}</p>}
      </div>
      {props.actions && <div className="actions">{props.actions}</div>}
    </header>
  );
}

export const RiskTag = ({ level, score }: { level: RiskLevel; score: number }) => (
  <span className={`tag risk-${level.toLowerCase()}`}>
    {level.charAt(0) + level.slice(1).toLowerCase()} <b>{score}</b>
  </span>
);

export const SeverityTag = ({ severity }: { severity: Severity }) => (
  <span className={`tag sev-${severity}`}>{severity.charAt(0).toUpperCase() + severity.slice(1)}</span>
);

/** A simple table. */
export function Rows(props: { head: string[]; rows: ReactNode[][] }) {
  return (
    <table className="data">
      <thead>
        <tr>
          {props.head.map((title) => (
            <th key={title}>{title}</th>
          ))}
        </tr>
      </thead>
      <tbody>
        {props.rows.map((cells, index) => (
          <tr key={index}>
            {cells.map((cell, column) => (
              <td key={column}>{cell}</td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function Field(props: { label: string; htmlFor: string; hint?: ReactNode; error?: string | null; children: ReactNode }) {
  return (
    <div className="field">
      <label htmlFor={props.htmlFor}>{props.label}</label>
      {props.children}
      {props.error ? (
        <p className="error" id={`${props.htmlFor}-note`} role="alert">
          {props.error}
        </p>
      ) : (
        props.hint && (
          <p className="hint" id={`${props.htmlFor}-note`}>
            {props.hint}
          </p>
        )
      )}
    </div>
  );
}

export function Notice(props: { kind: "info" | "warning" | "error"; children: ReactNode; action?: ReactNode }) {
  return (
    <div className={`notice ${props.kind}`} role={props.kind === "error" ? "alert" : "status"}>
      <div>{props.children}</div>
      {props.action}
    </div>
  );
}

export function Tabs<T extends string>(props: {
  label: string;
  tabs: { id: T; label: string; count?: number }[];
  value: T;
  onChange: (id: T) => void;
}) {
  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    const offset = event.key === "ArrowRight" ? 1 : event.key === "ArrowLeft" ? -1 : 0;
    if (!offset) return;
    const index = props.tabs.findIndex((tab) => tab.id === props.value);
    const next = (index + offset + props.tabs.length) % props.tabs.length;
    props.onChange(props.tabs[next].id);
    event.currentTarget.querySelectorAll<HTMLElement>("[role=tab]")[next].focus();
  };
  return (
    <div className="tabs" role="tablist" aria-label={props.label} onKeyDown={onKeyDown}>
      {props.tabs.map((tab) => (
        <button
          key={tab.id}
          role="tab"
          aria-selected={tab.id === props.value}
          tabIndex={tab.id === props.value ? 0 : -1}
          onClick={() => props.onChange(tab.id)}
        >
          {tab.label}
          {tab.count !== undefined && <span className="tab-count">{tab.count}</span>}
        </button>
      ))}
    </div>
  );
}
