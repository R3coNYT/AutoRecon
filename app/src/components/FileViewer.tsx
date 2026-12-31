import { ChevronLeft } from "lucide-react";
import { lazy, Suspense, useEffect, useState } from "react";
import { message, useBackend } from "../lib/backend";
import { Header, Notice } from "./ui";

const PdfViewer = lazy(() => import("./PdfViewer"));

const IMAGE = /\.(png|jpe?g|gif|webp)$/i;
const TEXT = /\.(txt|json|jsonl|xml|log|md|csv|nmap|gnmap|yaml|yml|html?|conf)$/i;
/** Same list as SAFE_TO_OPEN in results.rs: the others are only shown in their folder. */
const OPENS = /\.(pdf|json|txt|xml|log|md|csv|png|jpe?g|gif|webp|zip|yaml)$/i;
const MAX_TEXT = 1_500_000;

const kindOf = (name: string) =>
  /\.pdf$/i.test(name) ? "pdf" : IMAGE.test(name) ? "image" : TEXT.test(name) ? "text" : "other";

/** Shows a file of a scan inside the app. A page made by a scanned site is shown as text, never run. */
export function FileViewer(props: {
  id: string;
  version?: string;
  name: string;
  title: string;
  warning?: string | null;
  onClose: () => void;
}) {
  const backend = useBackend();
  const { id, version, name, onClose } = props;
  const kind = kindOf(name);
  const [content, setContent] = useState<ArrayBuffer | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    if (kind === "other") return;
    let current = true;
    backend.readFile(id, name, version).then(
      (bytes) => current && setContent(bytes),
      (error) => current && setFailure(message(error)),
    );
    return () => {
      current = false;
    };
  }, [backend, id, name, version, kind]);

  useEffect(() => {
    const close = (event: KeyboardEvent) => event.key === "Escape" && onClose();
    window.addEventListener("keydown", close);
    return () => window.removeEventListener("keydown", close);
  }, [onClose]);

  const run = (action: Promise<unknown>) => {
    setFailure(null);
    setSaved(false);
    return action.catch((error) => setFailure(message(error)));
  };
  return (
    <div className="page">
      <Header
        above={
          <button className="link back" onClick={onClose} autoFocus>
            <ChevronLeft size={15} aria-hidden="true" /> {props.title}
          </button>
        }
        title={<span className="mono">{name}</span>}
        actions={
          <>
            <button
              className="button"
              onClick={() => void run(backend.saveCopy(id, name, version).then((done) => setSaved(done)))}
            >
              Save a copy
            </button>
            {!version && (
              <button className="button" onClick={() => void run(backend.openItem(id, name))}>
                {OPENS.test(name) ? "Open in another program" : "Show in its folder"}
              </button>
            )}
          </>
        }
      />
      {props.warning && <Notice kind="warning">This PDF may not have the last decisions. {props.warning}</Notice>}
      {failure && <Notice kind="error">{failure}</Notice>}
      {saved && <Notice kind="info">The copy was saved.</Notice>}
      {kind === "other" ? (
        <p className="empty">This kind of file cannot be shown here.</p>
      ) : !content ? (
        !failure && <p className="empty">Reading the file…</p>
      ) : kind === "pdf" ? (
        <Suspense fallback={<p className="empty">Reading the file…</p>}>
          <PdfViewer data={content} onLink={(url) => void run(backend.openLink(url))} />
        </Suspense>
      ) : kind === "image" ? (
        <Picture name={name} data={content} />
      ) : (
        <Text data={content} />
      )}
    </div>
  );
}

function Text({ data }: { data: ArrayBuffer }) {
  const text = new TextDecoder().decode(data.byteLength > MAX_TEXT ? data.slice(0, MAX_TEXT) : data);
  return (
    <>
      {data.byteLength > MAX_TEXT && (
        <Notice kind="info">This file is long: only its beginning is shown. Save a copy to read all of it.</Notice>
      )}
      <pre className="scroll file-text" tabIndex={0}>
        {text || "This file is empty."}
      </pre>
    </>
  );
}

function Picture({ name, data }: { name: string; data: ArrayBuffer }) {
  const [url, setUrl] = useState<string | null>(null);
  const [broken, setBroken] = useState(false);
  useEffect(() => {
    // The window only allows images from the app itself or from data URLs
    const reader = new FileReader();
    const type = name.split(".").pop()!.toLowerCase().replace("jpg", "jpeg");
    reader.onload = () => setUrl(String(reader.result));
    reader.readAsDataURL(new Blob([data], { type: `image/${type}` }));
    return () => reader.abort();
  }, [name, data]);
  if (broken) return <p className="empty">This image is damaged and cannot be shown.</p>;
  return (
    <div className="scroll file-image">
      {url && <img src={url} alt={`Content of ${name}`} onError={() => setBroken(true)} />}
    </div>
  );
}
