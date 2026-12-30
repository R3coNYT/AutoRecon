import { ChevronLeft, Plus, X } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Select } from "../components/Select";
import { Field, Header, Notice } from "../components/ui";
import { message, useBackend } from "../lib/backend";
import { lines, RULES } from "../lib/scope";
import type { AccountKind, Credential, Scope } from "../lib/types";

const KINDS: Record<AccountKind, { label: string; hint: string }> = {
  password: { label: "Password", hint: "Password" },
  cookie: { label: "Cookie", hint: "name=value; other=value" },
  token: { label: "Token", hint: "eyJ…" },
};

type Lists = "targets" | "technologies" | "outOfScope" | "forbidden";
const LISTS: Lists[] = ["targets", "technologies", "outOfScope", "forbidden"];

const asText = (scope: Scope) =>
  Object.fromEntries(LISTS.map((list) => [list, scope[list].join("\n")])) as Record<Lists, string>;

/** What was agreed for a target. The scan obeys it, and the report shows it. */
export function ScopeEditor(props: {
  /** Empty while the target is not entered */
  target: string;
  scope: Scope;
  /** Rejects when the engine refuses the scope */
  onSave: (scope: Scope) => Promise<void>;
  onCancel: () => void;
}) {
  const backend = useBackend();
  const [texts, setTexts] = useState(() => asText(props.scope));
  const [accounts, setAccounts] = useState<Credential[]>(props.scope.credentials);
  const [rules, setRules] = useState(props.scope.rules);
  const [brief, setBrief] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);

  const run = async (work: () => Promise<void>) => {
    setBusy(true);
    setFailure(null);
    try {
      await work();
    } catch (error) {
      setFailure(message(error));
    }
    setBusy(false);
  };

  /** Adds what the brief says to what is already there. */
  const fill = () =>
    run(async () => {
      const found = await backend.parseScope(brief ?? "");
      const added = asText(found);
      setTexts((texts) =>
        Object.fromEntries(LISTS.map((list) => [list, lines(`${texts[list]}\n${added[list]}`).join("\n")])) as typeof texts);
      setAccounts((accounts) => [
        ...accounts.filter((old) => !found.credentials.some((account) => account.url === old.url && account.login === old.login)),
        ...found.credentials,
      ]);
      setRules((rules) => RULES.map((rule) => rule.key).filter((rule) => rules.includes(rule) || found.rules.includes(rule)));
      setBrief(null);
    });

  const save = (event: FormEvent) => {
    event.preventDefault();
    void run(() =>
      props.onSave({
        targets: lines(texts.targets),
        technologies: lines(texts.technologies),
        outOfScope: lines(texts.outOfScope),
        forbidden: lines(texts.forbidden),
        rules,
        // An empty line is not an account
        credentials: accounts.filter((account) => account.url.trim() || account.login.trim() || account.password),
      }));
  };

  const list = (key: Lists, label: string, hint: string, placeholder: string, rows: number) => (
    <Field label={label} htmlFor={key} hint={hint}>
      <textarea
        id={key}
        className={key === "forbidden" || key === "technologies" ? undefined : "mono"}
        rows={rows}
        value={texts[key]}
        placeholder={placeholder}
        spellCheck={false}
        aria-describedby={`${key}-note`}
        onChange={(e) => setTexts({ ...texts, [key]: e.target.value })}
      />
    </Field>
  );
  const change = (index: number, value: Partial<Credential>) =>
    setAccounts(accounts.map((account, i) => (i === index ? { ...account, ...value } : account)));

  return (
    <form className="page" onSubmit={save} noValidate>
      <Header
        above={
          <button type="button" className="link back" onClick={props.onCancel}>
            <ChevronLeft size={15} aria-hidden="true" /> New scan
          </button>
        }
        title={props.target ? <>Scope of <span className="mono">{props.target}</span></> : "Scope"}
        detail="Saved for this client and this target, and used by every scan of it."
        actions={
          brief === null && (
            <button type="button" className="button" onClick={() => setBrief("")}>
              Paste a brief
            </button>
          )
        }
      />
      {failure && <Notice kind="error">{failure}</Notice>}
      <div className="scroll">
        {brief !== null && (
          <section className="brief">
            <Field
              label="Brief"
              htmlFor="brief"
              hint="One title per part (Targets, Technologies, Out of scope, Forbidden), then one entry per line. Titles can be in French."
            >
              <textarea
                id="brief"
                className="mono"
                rows={9}
                autoFocus
                value={brief}
                spellCheck={false}
                placeholder={"Targets\nhttps://app.example.com/admin  # login: demo / password: …\n\nOut of scope\nhttps://status.example.com"}
                aria-describedby="brief-note"
                onChange={(e) => setBrief(e.target.value)}
              />
            </Field>
            <div className="actions">
              <button type="button" className="button primary" disabled={!brief.trim() || busy} onClick={() => void fill()}>
                Fill in the form
              </button>
              <button type="button" className="button" onClick={() => setBrief(null)}>
                Cancel
              </button>
            </div>
          </section>
        )}
        <div className="scope-form">
          <section>
            <h2>What to test</h2>
            {list("targets", "Targets", "Pages, names, IP addresses or ranges, one per line. With a list, nothing else is scanned: add *.example.com for the subdomains.",
              "https://app.example.com/admin\n203.0.113.10", 6)}
            <fieldset className="accounts">
              <legend>Accounts</legend>
              {accounts.map((account, index) => (
                <div className="account" key={index}>
                  <Select
                    id={`account-kind-${index}`}
                    label={`Kind of account ${index + 1}`}
                    value={account.kind}
                    options={(Object.keys(KINDS) as AccountKind[]).map((value) => ({ value, label: KINDS[value].label }))}
                    // What was typed is not a secret of another kind
                    onChange={(kind) => change(index, { kind, password: undefined })}
                  />
                  <input
                    className="mono"
                    aria-label={`Page of account ${index + 1}`}
                    placeholder={account.kind === "password" ? "Page where it signs in" : "Page that this session opens"}
                    value={account.url}
                    spellCheck={false}
                    onChange={(e) => change(index, { url: e.target.value })}
                  />
                  <input
                    aria-label={`Login of account ${index + 1}`}
                    placeholder={account.kind === "password" ? "Login" : "Name, if you want one"}
                    value={account.login}
                    autoComplete="off"
                    spellCheck={false}
                    onChange={(e) => change(index, { login: e.target.value })}
                  />
                  <input
                    type="password"
                    aria-label={`${KINDS[account.kind].label} of account ${index + 1}`}
                    placeholder={
                      props.scope.credentials.some((old) => old.url === account.url && old.login === account.login && old.kind === account.kind)
                        ? "Saved"
                        : KINDS[account.kind].hint
                    }
                    value={account.password ?? ""}
                    autoComplete="new-password"
                    onChange={(e) => change(index, { password: e.target.value || undefined })}
                  />
                  <button
                    type="button"
                    className="button icon"
                    aria-label={`Remove account ${index + 1}`}
                    onClick={() => setAccounts(accounts.filter((_, i) => i !== index))}
                  >
                    <X size={15} aria-hidden="true" />
                  </button>
                </div>
              ))}
              <button
                type="button"
                className="button small"
                onClick={() => setAccounts([...accounts, { url: "", login: "", kind: "password" }])}
              >
                <Plus size={14} aria-hidden="true" /> Add an account
              </button>
              <p className="hint">
                When the site asks for a code or signs in elsewhere (two-factor, SSO), sign in with your browser and paste the
                cookies or the token of that session. The scan visits the pages behind the login. It sends no form there and
                does not follow links that sign out, delete or send. Passwords, cookies and tokens never appear in a report.
                They stay on this computer, except when an AI runs the scan: OpenAI or Anthropic then receives them.
              </p>
            </fieldset>
            {list("technologies", "Known technologies", "With an exact version, such as PostgreSQL 16.2, known vulnerabilities are looked up.",
              "Debian 13\nPostgreSQL 16.2", 4)}
          </section>
          <section>
            <h2>What to leave alone</h2>
            {list("outOfScope", "Out of scope", "Never contacted, even through a link or a redirect. Names of companies are only shown in the report. Excluding one page of a scanned site turns off Nuclei and the directory search there.",
              "https://status.example.com\n*.partner.example", 6)}
            <fieldset>
              <legend>Rules that the scan applies</legend>
              {RULES.map((rule) => (
                <label className="check rule" key={rule.key}>
                  <input
                    type="checkbox"
                    checked={rules.includes(rule.key)}
                    onChange={(e) => setRules(e.target.checked ? [...rules, rule.key] : rules.filter((key) => key !== rule.key))}
                  />
                  <span>
                    {rule.label}
                    <span className="hint">{rule.effect}</span>
                  </span>
                </label>
              ))}
            </fieldset>
            {list("forbidden", "Rules in the words of the client", "Shown in the report. The scan only applies the boxes ticked above.",
              "No order with someone else's email address", 4)}
          </section>
        </div>
      </div>
      <footer className="action-bar">
        <p />
        <button type="button" className="button" onClick={props.onCancel}>
          Cancel
        </button>
        <button className="button primary" disabled={busy}>
          {busy ? "Saving…" : "Save scope"}
        </button>
      </footer>
    </form>
  );
}
