import { Check, ChevronDown } from "lucide-react";
import { useEffect, useId, useRef, useState, type KeyboardEvent } from "react";

export interface SelectOption<T extends string> {
  value: T;
  label: string;
}

const MAX_HEIGHT = 260;

/** Same look on Windows and Linux, where native menus follow the system theme. */
export function Select<T extends string>(props: {
  id: string;
  value: T;
  options: SelectOption<T>[];
  onChange: (value: T) => void;
  disabled?: boolean;
  /** Without a <label> for the id */
  label?: string;
}) {
  const { options } = props;
  const listId = useId();
  const button = useRef<HTMLButtonElement>(null);
  const list = useRef<HTMLUListElement>(null);
  const typed = useRef({ text: "", at: 0 });
  const [place, setPlace] = useState<{ left: number; width: number; top?: number; bottom?: number } | null>(null);
  const [active, setActive] = useState(0);
  const open = place !== null;
  const selected = Math.max(0, options.findIndex((option) => option.value === props.value));

  const show = () => {
    const box = button.current!.getBoundingClientRect();
    const below = window.innerHeight - box.bottom;
    const up = below < Math.min(MAX_HEIGHT, options.length * 34 + 16) && box.top > below;
    setActive(selected);
    setPlace({
      left: box.left,
      width: box.width,
      ...(up ? { bottom: window.innerHeight - box.top + 4 } : { top: box.bottom + 4 }),
    });
  };
  const close = () => setPlace(null);
  const choose = (index: number) => {
    props.onChange(options[index].value);
    close();
  };

  useEffect(() => {
    if (!open) return;
    const outside = (event: Event) => {
      const target = event.target as Node;
      if (!button.current?.contains(target) && !list.current?.contains(target)) close();
    };
    document.addEventListener("pointerdown", outside);
    document.addEventListener("scroll", outside, true);
    window.addEventListener("resize", close);
    return () => {
      document.removeEventListener("pointerdown", outside);
      document.removeEventListener("scroll", outside, true);
      window.removeEventListener("resize", close);
    };
  }, [open]);

  useEffect(() => {
    if (open) list.current?.children[active]?.scrollIntoView?.({ block: "nearest" });
  }, [open, active]);

  const onKeyDown = (event: KeyboardEvent) => {
    const { key } = event;
    if (key === "Tab") return close();
    if (key === "Escape") {
      if (open) event.preventDefault();
      return close();
    }
    const last = options.length - 1;
    const moves: Record<string, number> = {
      ArrowDown: Math.min(last, active + 1),
      ArrowUp: Math.max(0, active - 1),
      Home: 0,
      End: last,
    };
    if (key === "Enter" || (key === " " && !typed.current.text)) {
      event.preventDefault();
      if (open) choose(active);
      else show();
    } else if (key in moves) {
      event.preventDefault();
      if (open) setActive(moves[key]);
      else show();
    } else if (key.length === 1 && !event.ctrlKey && !event.altKey && !event.metaKey) {
      event.preventDefault();
      const recent = event.timeStamp - typed.current.at < 700;
      typed.current = { text: (recent ? typed.current.text : "") + key.toLowerCase(), at: event.timeStamp };
      const match = options.findIndex((option) => option.label.toLowerCase().startsWith(typed.current.text));
      if (!open) show();
      if (match >= 0) setActive(match);
      setTimeout(() => (typed.current.text = ""), 700);
    }
  };

  return (
    <>
      <button
        ref={button}
        id={props.id}
        type="button"
        role="combobox"
        aria-label={props.label}
        className="select"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-controls={listId}
        aria-activedescendant={open ? `${listId}-${active}` : undefined}
        disabled={props.disabled}
        onClick={() => (open ? close() : show())}
        onKeyDown={onKeyDown}
      >
        <span className="truncate">{options[selected]?.label}</span>
        <ChevronDown size={15} aria-hidden="true" />
      </button>
      {place && (
        <ul
          ref={list}
          id={listId}
          role="listbox"
          aria-labelledby={props.id}
          className={`select-menu${place.top === undefined ? " up" : ""}`}
          style={{ left: place.left, top: place.top, bottom: place.bottom, minWidth: place.width, maxHeight: MAX_HEIGHT }}
        >
          {options.map((option, index) => (
            <li
              key={option.value}
              id={`${listId}-${index}`}
              role="option"
              aria-selected={index === selected}
              className={index === active ? "active" : undefined}
              onPointerMove={() => index !== active && setActive(index)}
              onClick={() => choose(index)}
            >
              <span className="truncate">{option.label}</span>
              {index === selected && <Check size={15} aria-hidden="true" />}
            </li>
          ))}
        </ul>
      )}
    </>
  );
}
