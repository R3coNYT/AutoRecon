import { Minus, Plus } from "lucide-react";
import * as pdfjs from "pdfjs-dist/legacy/build/pdf.mjs";
import workerUrl from "pdfjs-dist/legacy/build/pdf.worker.min.mjs?url";
import type { PDFDocumentProxy } from "pdfjs-dist";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";

pdfjs.GlobalWorkerOptions.workerSrc = workerUrl;

const STEPS = [0.5, 0.75, 1, 1.25, 1.5, 2, 3];
const MARGIN = 56;
const WIDEST = 1100;

interface Size {
  width: number;
  height: number;
}
interface Chapter {
  title: string;
  page: number;
}

/** Where a link or a bookmark leads: page, from 1, and height from its bottom in points. */
async function destination(pdf: PDFDocumentProxy, dest: unknown): Promise<{ page: number; top: number | null } | null> {
  const target = typeof dest === "string" ? await pdf.getDestination(dest) : dest;
  if (!Array.isArray(target)) return null;
  const page = typeof target[0] === "number" ? target[0] : await pdf.getPageIndex(target[0]);
  const top = target[1]?.name === "XYZ" ? target[3] : target[1]?.name === "FitH" ? target[2] : null;
  return { page: page + 1, top: typeof top === "number" ? top : null };
}

/** A PDF read by the app itself: no other program, and nothing in it can run. */
export default function PdfViewer({ data, onLink }: { data: ArrayBuffer; onLink: (url: string) => void }) {
  const scroller = useRef<HTMLDivElement>(null);
  const [pdf, setPdf] = useState<PDFDocumentProxy | null>(null);
  const [sizes, setSizes] = useState<Size[]>([]);
  const [chapters, setChapters] = useState<Chapter[]>([]);
  const [failure, setFailure] = useState(false);
  const [room, setRoom] = useState(0);
  const [zoom, setZoom] = useState(1);
  const [current, setCurrent] = useState(1);

  useEffect(() => {
    let stopped = false;
    // The library takes the bytes away, so it gets a copy
    const task = pdfjs.getDocument({ data: data.slice(0), useWasm: false });
    (async () => {
      const opened = await task.promise;
      const found: Size[] = [];
      for (let number = 1; number <= opened.numPages; number++) {
        const { width, height } = (await opened.getPage(number)).getViewport({ scale: 1 });
        found.push({ width, height });
      }
      const outline: Chapter[] = [];
      for (const item of (await opened.getOutline()) ?? []) {
        const place = await destination(opened, item.dest).catch(() => null);
        if (place) outline.push({ title: item.title, page: place.page });
      }
      if (stopped) return;
      setSizes(found);
      setChapters(outline);
      setPdf(opened);
    })().catch(() => !stopped && setFailure(true));
    return () => {
      stopped = true;
      void task.destroy();
    };
  }, [data]);

  useLayoutEffect(() => {
    const box = scroller.current!;
    const measure = () => setRoom(box.clientWidth);
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(box);
    return () => observer.disconnect();
  }, []);

  const widest = Math.max(1, ...sizes.map((size) => size.width));
  const scale = (Math.min(Math.max(room - MARGIN, 200), WIDEST) / widest) * zoom;

  const pageAt = (number: number) => scroller.current?.querySelector<HTMLElement>(`[data-page="${number}"]`);
  const goTo = useCallback(
    (page: number, top: number | null = null) => {
      const box = scroller.current;
      const element = box?.querySelector<HTMLElement>(`[data-page="${page}"]`);
      if (!box || !element) return;
      const inside = top === null ? 0 : Math.max(0, (sizes[page - 1].height - top) * scale - 16);
      box.scrollTo?.({ top: element.offsetTop + inside - 12 });
    },
    [scale, sizes],
  );
  const follow = useCallback(
    async (link: { url?: string; dest?: unknown }) => {
      if (link.url) return onLink(link.url);
      const place = pdf && (await destination(pdf, link.dest).catch(() => null));
      if (place) goTo(place.page, place.top);
    },
    [pdf, onLink, goTo],
  );

  // The same place of the document stays on the screen when its size changes
  const place = useRef({ page: 1, part: 0 });
  useLayoutEffect(() => {
    const element = pageAt(place.current.page);
    if (element) scroller.current!.scrollTop = element.offsetTop + place.current.part * element.offsetHeight;
  }, [scale]);
  const onScroll = () => {
    const top = scroller.current!.scrollTop;
    let page = 1;
    while (page < sizes.length && pageAt(page + 1)!.offsetTop <= top + 80) page++;
    const element = pageAt(page);
    if (element) place.current = { page, part: (top - element.offsetTop) / element.offsetHeight };
    setCurrent(page);
  };

  if (failure) return <p className="empty">This PDF is damaged and cannot be shown.</p>;
  const chapter = chapters.findLast((item) => item.page <= current);
  const step = (way: 1 | -1) => setZoom(STEPS[Math.min(STEPS.length - 1, Math.max(0, STEPS.indexOf(zoom) + way))]);
  return (
    <div className="live pdf">
      {chapters.length > 1 && (
        <ul className="host-list" aria-label="Chapters">
          {chapters.map((item, index) => (
            <li key={index}>
              <button aria-current={item === chapter || undefined} onClick={() => goTo(item.page)}>
                <span className="truncate">{item.title}</span>
                <span className="host-meta">Page {item.page}</span>
              </button>
            </li>
          ))}
        </ul>
      )}
      <div className="pdf-pages" ref={scroller} onScroll={onScroll} tabIndex={0} role="document" aria-label="Pages">
        {!pdf && <p className="empty">Reading the file…</p>}
        {pdf &&
          room > 0 &&
          sizes.map((size, index) => (
            <Page key={index} pdf={pdf} number={index + 1} size={size} scale={scale} onFollow={follow} />
          ))}
      </div>
      {pdf && (
        <div className="pdf-tools">
          <span className="num">
            {current} / {sizes.length}
          </span>
          <button className="button icon" aria-label="Zoom out" disabled={zoom === STEPS[0]} onClick={() => step(-1)}>
            <Minus size={15} aria-hidden="true" />
          </button>
          <button className="button icon" aria-label="Zoom in" disabled={zoom === STEPS.at(-1)} onClick={() => step(1)}>
            <Plus size={15} aria-hidden="true" />
          </button>
        </div>
      )}
    </div>
  );
}

interface Link {
  rect: [number, number, number, number];
  url?: string;
  dest?: unknown;
}

/** Drawn only near the screen: a report can have hundreds of pages. */
function Page(props: {
  pdf: PDFDocumentProxy;
  number: number;
  size: Size;
  scale: number;
  onFollow: (link: Link) => void;
}) {
  const { pdf, number, size, scale } = props;
  const holder = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const text = useRef<HTMLDivElement>(null);
  const [near, setNear] = useState(false);
  const [links, setLinks] = useState<Link[]>([]);

  useEffect(() => {
    const observer = new IntersectionObserver(([entry]) => setNear(entry.isIntersecting), {
      root: holder.current!.parentElement,
      rootMargin: "800px 0px",
    });
    observer.observe(holder.current!);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    if (!near) return;
    let stop = () => {};
    let stopped = false;
    (async () => {
      const page = await pdf.getPage(number);
      if (stopped) return;
      const viewport = page.getViewport({ scale });
      const sharp = page.getViewport({ scale: scale * Math.min(window.devicePixelRatio || 1, 2) });
      const surface = canvas.current!;
      surface.width = Math.floor(sharp.width);
      surface.height = Math.floor(sharp.height);
      const drawing = page.render({ canvas: surface, viewport: sharp });
      const words = new pdfjs.TextLayer({
        textContentSource: page.streamTextContent(),
        container: text.current!,
        viewport,
      });
      stop = () => {
        drawing.cancel();
        words.cancel();
      };
      text.current!.replaceChildren();
      const [annotations] = await Promise.all([page.getAnnotations(), drawing.promise, words.render()]);
      if (!stopped)
        setLinks(
          annotations
            .filter((item) => item.subtype === "Link" && (item.url || item.dest))
            .map(({ url, dest, rect }) => ({
              url,
              dest,
              rect: [...viewport.convertToViewportPoint(rect[0], rect[1]), ...viewport.convertToViewportPoint(rect[2], rect[3])] as Link["rect"],
            })),
        );
    })().catch((error) => {
      if (!stopped && error?.name !== "RenderingCancelledException") console.error(error);
    });
    return () => {
      stopped = true;
      stop();
      setLinks([]);
    };
  }, [near, pdf, number, scale]);

  return (
    <div
      ref={holder}
      className="pdf-page"
      data-page={number}
      aria-label={`Page ${number}`}
      style={{ width: size.width * scale, height: size.height * scale, ["--total-scale-factor" as string]: scale }}
    >
      {near && (
        <>
          <canvas ref={canvas} aria-hidden="true" />
          <div ref={text} className="textLayer" />
          {links.map((link, index) => {
            const [x1, y1, x2, y2] = link.rect;
            return (
              <button
                key={index}
                className="pdf-link"
                aria-label={link.url ?? "Go to this part"}
                title={link.url}
                tabIndex={-1}
                style={{
                  left: Math.min(x1, x2),
                  top: Math.min(y1, y2),
                  width: Math.abs(x2 - x1),
                  height: Math.abs(y2 - y1),
                }}
                onClick={() => props.onFollow(link)}
              />
            );
          })}
        </>
      )}
    </div>
  );
}
